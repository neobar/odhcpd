/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <arpa/inet.h>
#include "../src/ndp-prime-cache.h"

int main(void)
{
	struct prime_cache c = {};
	struct in6_addr addr;
	uint8_t mac[] = {2,1,2,3,4,5};

	assert(inet_pton(AF_INET6, "2001:db8::55", &addr) == 1);
	prime_record(&c, &addr, mac, PRIME_SOURCE, 1);
	struct relay_state *s = &c.entries[0].relay;
	assert(!relay_current(s, 1));
	for (unsigned bits = 0; bits < RELAY_ALL; bits++) {
		assert(relay_sample(s, RELAY_ALL, 1) == RELAY_SAME);
		assert(relay_sample(s, bits, 2) == RELAY_GAP);
		assert(s->missing == (RELAY_ALL ^ bits));
		assert(!relay_needed(s, 2));
		assert(relay_sample(s, bits, 3) == RELAY_SAME);
		assert(!relay_needed(s, 3)); /* Silent clients stay unconfirmed. */
		s->reply = 4;
		assert(relay_sample(s, bits, 5) == RELAY_NEEDED);
		assert(relay_needed(s, 5));
		assert(relay_sample(s, bits, 6) == RELAY_SAME);
		assert(!relay_current(s, 26));
		assert(!relay_needed(s, 26));
		assert(relay_sample(s, bits, 34) == RELAY_SAME);
		assert(!relay_needed(s, 34));
		assert(relay_sample(s, RELAY_ALL, 35) == RELAY_RESTORED);
		assert(!s->reply && !s->requested);
	}
	assert(relay_sample(s, 0, 40) == RELAY_GAP);
	s->reply = 40;
	assert(relay_sample(s, RELAY_LAN, 40) == RELAY_CHANGED);
	assert(!relay_needed(s, 40));
	assert(relay_sample(s, RELAY_ALL, 41) == RELAY_RESTORED);
	assert(relay_sample(s, RELAY_PROXY, 42) == RELAY_GAP);
	s->reply = 43;
	assert(relay_sample(s, RELAY_PROXY, 73) == RELAY_SAME);
	const time_t idle = 1 + PRIME_CLIENT_IDLE;
	prime_record(&c, &addr, mac, PRIME_SOURCE, idle);
	assert(!s->known);
	relay_sample(s, 0, idle + 1);
	mac[1]++;
	prime_record(&c, &addr, mac, PRIME_SOURCE, idle + 2);
	assert(c.entries[0].conflict && !s->known);
	return 0;
}
