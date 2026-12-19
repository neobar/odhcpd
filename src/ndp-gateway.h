/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

#include <arpa/inet.h>
#include <stdbool.h>
#include <string.h>

/* Omitted pairs are normal in a partial netifd update. An explicit
 * replacement must be valid in full before either address is usable. */
static inline bool prime_gateway_update(struct in6_addr *gateway, struct in6_addr *hop,
					bool *automatic, const char *gw, const char *nh)
{
	struct in6_addr g = {}, h = {};

	if (!gw && !nh)
		return true;
	bool ag = gw && !strcmp(gw, "auto"), ah = nh && !strcmp(nh, "auto");
	if (!gw || !nh ||
	    (!ag && (inet_pton(AF_INET6, gw, &g) != 1 || (g.s6_addr[0] & 0xe0) != 0x20)) ||
	    (!ah && (inet_pton(AF_INET6, nh, &h) != 1 || !IN6_IS_ADDR_LINKLOCAL(&h)))) {
		*automatic = false;
		*gateway = *hop = in6addr_any;
		return false;
	}
	*automatic = ag || ah;
	*gateway = g;
	*hop = h;
	return true;
}
