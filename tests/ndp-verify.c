/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <arpa/inet.h>
#include "../src/ndp-prime-cache.h"

static void checksum(uint8_t *p, size_t n)
{
	p[42] = p[43] = 0;
	uint16_t sum = verify_checksum(p, n);
	p[42] = sum >> 8;
	p[43] = sum;
	assert(verify_packet(p, n));
}

int main(void)
{
	struct prime_cache cache = {};
	struct in6_addr client, ll, gateway;
	uint8_t mac[] = {2, 1, 2, 3, 4, 5};
	uint8_t token[12] = {1, 3, 5, 7};
	uint8_t p[72] = { [0] = 0x60, [5] = 32, [6] = 58, [7] = 255,
		[40] = 136, [44] = 0x40, [64] = 2, [65] = 1 };

	assert(inet_pton(AF_INET6, "2001:db8::2", &client));
	assert(inet_pton(AF_INET6, "fe80::1", &ll));
	assert(inet_pton(AF_INET6, "2001:db8::1", &gateway));
	memcpy(p + 8, &client, 16);
	memcpy(p + 24, &ll, 16);
	memcpy(p + 48, &client, 16);
	memcpy(p + 66, mac, 6);
	checksum(p, sizeof(p));
	assert(verify_na(p, 72, &client, &ll, mac));
	assert(!verify_router_na(p, 72, &client, &ll, mac));
	p[44] |= 0x80;
	assert(verify_router_na(p, 72, &client, &ll, mac));
	p[8] ^= 1;
	assert(!verify_router_na(p, 72, &client, &ll, mac));
	p[8] ^= 1;
	p[44] = 0x80;
	assert(!verify_router_na(p, 72, &client, &ll, mac));
	p[44] = 0x40;
	assert(!verify_na(p, 72, &gateway, &ll, mac));
	assert(!verify_na(p, 72, &client, &gateway, mac));
	for (size_t n = 0; n < 72; n++)
		assert(!verify_packet(p, n));
	p[7]--;
	assert(!verify_na(p, 72, &client, &ll, mac));
	p[7]++;
	p[71]++;
	assert(!verify_packet(p, 72));
	assert(!verify_na(p, 72, &client, &ll, mac));
	p[71]--;
	p[65] = 0;
	assert(!verify_na(p, 72, &client, &ll, mac));
	p[5] = 16;
	p[40] = 129;
	memcpy(p + 8, &gateway, 16);
	memcpy(p + 24, &client, 16);
	memcpy(p + 44, token, 12);
	checksum(p, 56);
	assert(verify_echo(p, 56, &gateway, &client, token));
	assert(!verify_echo(p, 56, &ll, &client, token));
	assert(!verify_echo(p, 56, &gateway, &ll, token));
	token[11]++;
	assert(!verify_echo(p, 56, &gateway, &client, token));

	prime_record(&cache, &client, mac, PRIME_SOURCE, 1);
	struct prime_entry *e = cache.entries;
	e->check.stage = VERIFIED;
	prime_record(&cache, &client, mac, PRIME_NEIGHBOR, 81);
	assert(e->check.stage == VERIFIED);
	const time_t idle = 1 + PRIME_CLIENT_IDLE;
	prime_record(&cache, &client, mac, PRIME_SOURCE, idle);
	assert(e->check.stage == VERIFY_IDLE);
	e->check.stage = WAIT_ECHO;
	prime_record(&cache, &client, NULL, PRIME_LOST, idle + 1);
	assert(e->check.stage == VERIFY_IDLE);
	e->check.stage = VERIFIED;
	mac[5]++;
	prime_record(&cache, &client, mac, PRIME_SOURCE, idle + 2);
	assert(e->conflict && e->check.stage == VERIFY_IDLE);
	return 0;
}
