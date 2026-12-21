/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stddef.h>
#include "../src/ndp-gateway.h"

int main(void)
{
	struct in6_addr g = {}, h = {};
	bool automatic = false;
	const char *gw = "2001:db8::1", *nh = "fe80::1";
	const char *invalid[][2] = {
		{ NULL, nh }, { gw, NULL }, { "", nh }, { gw, "bad" },
		{ nh, nh }, { gw, gw }, { "::", nh },
	};

	for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++) {
		assert(prime_gateway_update(&g, &h, &automatic, gw, nh));
		assert(prime_gateway_update(&g, &h, &automatic, NULL, NULL));
		assert(!IN6_IS_ADDR_UNSPECIFIED(&g) && IN6_IS_ADDR_LINKLOCAL(&h));
		assert(!prime_gateway_update(&g, &h, &automatic, invalid[i][0], invalid[i][1]));
		assert(IN6_IS_ADDR_UNSPECIFIED(&g) && IN6_IS_ADDR_UNSPECIFIED(&h));
	}
	assert(prime_gateway_update(&g, &h, &automatic, "auto", "auto") && automatic);
	assert(IN6_IS_ADDR_UNSPECIFIED(&g) && IN6_IS_ADDR_UNSPECIFIED(&h));
	assert(prime_gateway_update(&g, &h, &automatic, NULL, NULL) && automatic);
	assert(prime_gateway_update(&g, &h, &automatic, gw, "auto") && automatic);
	assert(!IN6_IS_ADDR_UNSPECIFIED(&g) && IN6_IS_ADDR_UNSPECIFIED(&h));
	assert(prime_gateway_update(&g, &h, &automatic, "auto", nh) && automatic);
	assert(IN6_IS_ADDR_UNSPECIFIED(&g) && IN6_IS_ADDR_LINKLOCAL(&h));
	assert(!prime_gateway_update(&g, &h, &automatic, "auto", NULL) && !automatic);
	assert(prime_gateway_update(&g, &h, &automatic, gw, nh) && !automatic);
	return 0;
}
