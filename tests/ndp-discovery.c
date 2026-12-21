/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <arpa/inet.h>
#include "../src/ndp-discovery.h"

static struct in6_addr ip(const char *value)
{
	struct in6_addr a;
	assert(inet_pton(AF_INET6, value, &a) == 1);
	return a;
}

int main(void)
{
	struct prime_routes r = {};
	struct in6_addr first = ip("fe80::1"), second = ip("fe80::2");
	struct prime_path p = { .source = ip("2001:db8::3"), .mac = { 2, 1 } };
	struct prime_router candidates[] = {
		{ ip("2001:db8::3"), { 2, 1 } },
		{ ip("2001:db8:1::1"), { 2, 1 } },
		{ ip("2001:db8::1"), { 2, 2 } },
		{ ip("2001:db8::42"), { 2, 1 } },
		{ ip("2001:db8::43"), { 2, 1 } },
	};

	prime_default(&r, &first, 0, 1);
	prime_default(&r, &second, 64, 512);
	prime_default(&r, &first, 64, 1024);
	assert(r.found && !r.ambiguous && IN6_ARE_ADDR_EQUAL(&r.hop, &second));
	prime_default(&r, &first, 64, 512);
	assert(r.ambiguous);
	prime_default(&r, &first, 64, 256);
	assert(!r.ambiguous && IN6_ARE_ADDR_EQUAL(&r.hop, &first));

	assert(!prime_select_gateway(&p, candidates, 3) && IN6_IS_ADDR_UNSPECIFIED(&p.gateway));
	assert(prime_select_gateway(&p, candidates, 5) == PR_AMBIGUOUS_GATEWAY);
	assert(IN6_IS_ADDR_UNSPECIFIED(&p.gateway));
	assert(!prime_select_gateway(&p, candidates, 4));
	assert(IN6_ARE_ADDR_EQUAL(&p.gateway, &candidates[3].addr));
	p.gateway = ip("2001:db8::9");
	assert(!prime_select_gateway(&p, candidates, 5) && p.gateway.s6_addr[15] == 9);
	struct prime_path last = { .index = 5, .hop = first, .mac = { 2, 1 },
				   .gateway = ip("2001:db8::42") };
	struct prime_path next = { .index = 5, .hop = first, .mac = { 2, 1 },
				   .source = ip("2001:db8::abcd") };
	assert(prime_fallback(&next, &last, false) == PR_NONE && next.origin == PATH_CACHED);
	assert(IN6_ARE_ADDR_EQUAL(&next.gateway, &last.gateway));
	assert(prime_recheck(next.origin, PATH_NEIGHBOR, 1, 300));
	assert(!prime_recheck(next.origin, PATH_CACHED, 299, 300));
	assert(prime_recheck(next.origin, PATH_CACHED, 300, 300));
	assert(!prime_recheck(PATH_FIXED, PATH_CACHED, 600, 300));
	for (int i = 0; i < 5; i++) {
		struct prime_path changed = next;
		switch (i) {
		case 0: changed.index++; break;
		case 1: changed.mac[1]++; break;
		case 2: changed.hop = second; break;
		case 3: changed.source = ip("2001:db8:1::3"); break;
		case 4: last = (struct prime_path){}; break;
		}
		assert(!prime_same_router(&changed, &last));
		assert(prime_fallback(&changed, &last, false) == PR_BOOTSTRAP_DISABLED);
		assert(prime_fallback(&changed, &last, true) == PR_NONE && changed.origin == PATH_PROBE);
		assert(changed.gateway.s6_addr[15] == 1 && !memcmp(&changed.gateway, &changed.source, 8));
	}
	next.source = ip("2001:db8::1");
	assert(prime_fallback(&next, &last, true) == PR_NO_GLOBAL_ROUTER_NEIGHBOR);
	assert(prime_fallback(&next, &last, false) == PR_BOOTSTRAP_DISABLED);
	for (unsigned i = 0; i < PR_COUNT; i++)
		assert(prime_reason_name(i) && (i == PR_INVALID_SCAN_RESULT ||
		       prime_policy(i) != prime_policy(PR_INVALID_SCAN_RESULT)));
	assert(prime_policy(PR_SCAN_TIMEOUT) == prime_policy(PR_SCAN_INTERRUPTED));
	assert(strcmp(prime_reason_name(PR_SCAN_TIMEOUT), prime_reason_name(PR_SCAN_INTERRUPTED)));
	assert(!prime_policy(PR_CHECKING_GATEWAY)->fault);
	assert(prime_policy(PR_ECHO_TIMEOUT)->fault);
	assert(!strcmp(prime_policy(PR_MULTIPATH)->action, "unavailable"));
	assert(prime_policy(PR_COUNT) == prime_policy(PR_INVALID_SCAN_RESULT));
	unsigned streak = 0;
	assert(prime_scan_retry_ms(PR_SCAN_TIMEOUT, &streak) == 2000);
	assert(prime_scan_retry_ms(PR_SCAN_INTERRUPTED, &streak) == 2000);
	for (int i = 0; i < 10; i++) {
		assert(!prime_scan_retry_ms(PR_SCAN_TIMEOUT, &streak));
		assert(prime_policy(PR_SCAN_TIMEOUT)->state == PRIME_UNKNOWN);
	}
	assert(streak == 12);
	assert(!prime_scan_retry_ms(PR_NONE, &streak) && !streak);
	assert(!prime_scan_retry_ms(PR_MULTIPATH, &streak) && streak == 1);
	assert(!prime_scan_retry_ms(PR_NEXT_HOP_CHANGED, &streak) && !streak);
	assert(prime_policy(PR_SCAN_INTERRUPTED)->state == PRIME_UNKNOWN);
	assert(prime_policy(PR_MULTIPATH)->state == PRIME_UNKNOWN);
	assert(prime_policy(PR_SOURCE_SPECIFIC_ROUTE)->state == PRIME_UNKNOWN);
	assert(prime_policy(PR_ROUTER_CAPACITY)->state == PRIME_UNKNOWN);
	assert(prime_policy(PR_NO_ROUTER_NEIGHBOR)->state == PRIME_INVALID);
	assert(prime_policy(PR_NO_MATCHING_DEFAULT)->state == PRIME_INVALID);
	assert(prime_policy(PR_NEXT_HOP_CHANGED)->state == PRIME_INVALID);
	assert(prime_policy(PR_VERIFIED)->state == PRIME_OK);
	return 0;
}
