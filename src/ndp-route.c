/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/rtnetlink.h>
#include "ndp-discovery.h"

/* ECMP usually has no top-level OIF. Only skip a whole group when every
 * member can be attributed to another link. Do not select an ECMP hop. */
static enum prime_reason multipath_scope(const struct rtattr *attr, int master, unsigned oif)
{
	const struct rtnexthop *nh = RTA_DATA(attr);
	int left = RTA_PAYLOAD(attr);
	bool match = oif == (unsigned)master;

	if (!left)
		return PR_INVALID_SNAPSHOT;
	while (left) {
		if (left < (int)sizeof(*nh) || !RTNH_OK(nh, left) ||
		    RTNH_ALIGN(nh->rtnh_len) > left || nh->rtnh_ifindex <= 0)
			return PR_INVALID_SNAPSHOT;
		if (nh->rtnh_ifindex == master)
			match = true;
		left -= RTNH_ALIGN(nh->rtnh_len);
		nh = RTNH_NEXT(nh);
	}
	return match ? PR_MULTIPATH : PR_NONE;
}

enum prime_reason prime_route_row(const struct prime_path *path, const struct nlmsghdr *h,
				  struct prime_routes *routes)
{
	struct rtmsg *rt = NLMSG_DATA(h);
	struct in6_addr src = {}, hop = {};
	const struct rtattr *multipath = NULL;
	bool has_src = false;
	uint32_t table, index = 0, metric = 0;
	int len;

	if ((h->nlmsg_type != RTM_NEWROUTE && (routes || h->nlmsg_type != RTM_DELROUTE)) ||
	    h->nlmsg_len < NLMSG_LENGTH(sizeof(*rt)))
		return PR_INVALID_SNAPSHOT;
	if (rt->rtm_family != AF_INET6 || rt->rtm_type != RTN_UNICAST || rt->rtm_dst_len)
		return PR_NONE;
	table = rt->rtm_table;
	len = RTM_PAYLOAD(h);
	for (struct rtattr *a = RTM_RTA(rt); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		unsigned n = RTA_PAYLOAD(a);
		if (a->rta_type == RTA_GATEWAY && n == 16)
			memcpy(&hop, RTA_DATA(a), 16);
		else if (a->rta_type == RTA_SRC && n == 16) {
			memcpy(&src, RTA_DATA(a), 16);
			has_src = true;
		} else if (a->rta_type == RTA_OIF && n == 4)
			memcpy(&index, RTA_DATA(a), 4);
		else if (a->rta_type == RTA_TABLE && n == 4)
			memcpy(&table, RTA_DATA(a), 4);
		else if (a->rta_type == RTA_PRIORITY && n == 4)
			memcpy(&metric, RTA_DATA(a), 4);
		else if (a->rta_type == RTA_MULTIPATH) {
			if (multipath)
				return PR_INVALID_SNAPSHOT;
			multipath = a;
		} else if (a->rta_type == RTA_GATEWAY || a->rta_type == RTA_SRC ||
			 a->rta_type == RTA_OIF || a->rta_type == RTA_TABLE || a->rta_type == RTA_PRIORITY)
			return PR_INVALID_SNAPSHOT;
	}
	if (len)
		return PR_INVALID_SNAPSHOT;
	if (table != RT_TABLE_MAIN)
		return PR_NONE;
	if (!multipath && index && index != (unsigned)path->index)
		return PR_NONE;
	if (rt->rtm_src_len) {
		if (!has_src || rt->rtm_src_len > 128)
			return PR_INVALID_SNAPSHOT;
		/* The observer represents the whole /64, not just its own host. */
		unsigned bits = rt->rtm_src_len > 64 ? 64 : rt->rtm_src_len;
		unsigned bytes = bits / 8;
		if (memcmp(&src, &path->source, bytes) ||
		    (bits % 8 && ((src.s6_addr[bytes] ^ path->source.s6_addr[bytes]) >> (8 - bits % 8))))
			return PR_NONE;
	}
	if (multipath)
		return multipath_scope(multipath, path->index, index);
	if (!index)
		return PR_INVALID_SNAPSHOT;
	if (rt->rtm_src_len > 64)
		return PR_SOURCE_SPECIFIC_ROUTE;
	if (!routes)
		return PR_ROUTE_CHANGED;
	prime_default(routes, &hop, rt->rtm_src_len, metric);
	return PR_NONE;
}
