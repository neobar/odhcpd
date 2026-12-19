/* SPDX-License-Identifier: GPL-2.0-only */
#include <netinet/icmp6.h>
#include "ndp-ns.h"
#include "ndp-verify.h"
#include "ndp-wan.h"

/* Direct ICMPv6 only. Use byte offsets so AF_PACKET alignment is immaterial.
 * Ignore link padding beyond the declared IPv6 payload. */
enum ndp_ns_error ndp_ns_parse(const void *packet, size_t len, struct ndp_ns *ns)
{
	const uint8_t *p = packet;
	struct in6_addr dst;

	if (len < 64)
		return NS_TRUNCATED;
	size_t end = 40 + ((unsigned)p[4] << 8) + p[5];
	if (end < 64 || end > len)
		return NS_TRUNCATED;
	if (p[0] >> 4 != 6 || p[6] != IPPROTO_ICMPV6 || p[7] != 255 ||
	    p[40] != ND_NEIGHBOR_SOLICIT || p[41])
		return NS_HEADER;

	memcpy(&ns->source, p + 8, 16);
	memcpy(&dst, p + 24, 16);
	memcpy(&ns->target, p + 48, 16);
	ns->is_dad = IN6_IS_ADDR_UNSPECIFIED(&ns->source);
	ns->multicast = IN6_IS_ADDR_MULTICAST(&dst);
	if (IN6_IS_ADDR_MULTICAST(&ns->source) || IN6_IS_ADDR_LOOPBACK(&ns->source) ||
	    IN6_IS_ADDR_UNSPECIFIED(&ns->target) || IN6_IS_ADDR_LOOPBACK(&ns->target) ||
	    IN6_IS_ADDR_MULTICAST(&ns->target))
		return NS_ADDRESS;
	if ((ns->is_dad && !ns->multicast) || !wan_ns_destination(&dst, &ns->target))
		return NS_DESTINATION;
	if (verify_checksum(p, end))
		return NS_CHECKSUM;
	for (size_t i = 64; i < end;) {
		if (end - i < 8 || !p[i+1] || 8U * p[i+1] > end - i ||
		    (ns->is_dad && p[i] == ND_OPT_SOURCE_LINKADDR))
			return NS_OPTION;
		i += 8U * p[i+1];
	}
	return NS_OK;
}
