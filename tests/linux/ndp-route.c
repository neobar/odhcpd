/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <arpa/inet.h>
#include <linux/rtnetlink.h>
#include "../../src/ndp-discovery.h"

struct message {
	struct nlmsghdr h;
	struct rtmsg rt;
	uint32_t attrs[64];
};

static struct message route(void)
{
	return (struct message){
		.h = { .nlmsg_type = RTM_NEWROUTE, .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)) },
		.rt = { .rtm_family = AF_INET6, .rtm_table = RT_TABLE_MAIN, .rtm_type = RTN_UNICAST },
	};
}

static void append(struct message *m, unsigned type, const void *data, unsigned size)
{
	assert(m->h.nlmsg_len + RTA_SPACE(size) <= sizeof(*m));
	struct rtattr *a = (void *)((char *)m + m->h.nlmsg_len);
	a->rta_type = type;
	a->rta_len = RTA_LENGTH(size);
	memcpy(RTA_DATA(a), data, size);
	m->h.nlmsg_len += RTA_SPACE(size);
}

static void check(const struct prime_path *p, struct message m, enum prime_reason expected)
{
	struct prime_routes routes = {};
	assert(prime_route_row(p, &m.h, &routes) == expected);
	assert(!routes.found);
	assert(prime_route_row(p, &m.h, NULL) == expected);
	m.h.nlmsg_type = RTM_DELROUTE;
	assert(prime_route_row(p, &m.h, NULL) == expected);
}

int main(void)
{
	struct prime_path p = { .index = 5 };
	struct prime_routes routes = {};
	struct message single = route(), group = route();
	struct in6_addr gateway, other;
	assert(inet_pton(AF_INET6, "fe80::1", &gateway) == 1);
	assert(inet_pton(AF_INET6, "2001:db8:1::1", &p.source) == 1);
	assert(inet_pton(AF_INET6, "2001:db8:2::", &other) == 1);
	append(&single, RTA_OIF, &p.index, sizeof(p.index));
	append(&single, RTA_GATEWAY, &gateway, sizeof(gateway));
	assert(prime_route_row(&p, &single.h, &routes) == PR_NONE && routes.found);
	assert(prime_route_row(&p, &single.h, NULL) == PR_ROUTE_CHANGED);
	single.h.nlmsg_type = RTM_DELROUTE;
	assert(prime_route_row(&p, &single.h, NULL) == PR_ROUTE_CHANGED);
	single.h.nlmsg_type = RTM_NEWROUTE;

	/* Each hop carries a nested gateway. Walk by rtnh_len, not sizeof. */
	struct hop {
		struct rtnexthop nh;
		struct rtattr attr;
		struct in6_addr addr;
	} hops[2];
	for (int i = 0; i < 2; i++)
		hops[i] = (struct hop){
			.nh = { .rtnh_len = sizeof(struct hop), .rtnh_ifindex = 7 + i },
			.attr = { .rta_type = RTA_GATEWAY, .rta_len = RTA_LENGTH(16) },
			.addr = gateway,
		};
	append(&group, RTA_MULTIPATH, hops, sizeof(hops));
	check(&p, group, PR_NONE);
	assert(prime_route_row(&p, &group.h, &routes) == PR_NONE);
	assert(routes.found && !routes.ambiguous && IN6_ARE_ADDR_EQUAL(&routes.hop, &gateway));

	p.index = 8;
	check(&p, single, PR_NONE);
	check(&p, group, PR_MULTIPATH);
	p.index = 7;
	check(&p, group, PR_MULTIPATH);
	struct message scoped = group;
	append(&scoped, RTA_TABLE, &(uint32_t){100}, 4);
	check(&p, scoped, PR_NONE);
	scoped = group;
	scoped.rt.rtm_src_len = 64;
	append(&scoped, RTA_SRC, &other, 16);
	check(&p, scoped, PR_NONE);
	scoped.rt.rtm_src_len = 80;
	check(&p, scoped, PR_NONE);
	scoped = group;
	scoped.rt.rtm_src_len = 64;
	append(&scoped, RTA_SRC, &p.source, 16);
	check(&p, scoped, PR_MULTIPATH);

	p.index = 5;
	for (unsigned n = 0; n < sizeof(hops); n++) {
		if (n == sizeof(struct hop))
			continue; /* A complete one-hop group is valid. */
		struct message bad = route();
		append(&bad, RTA_MULTIPATH, hops, n);
		check(&p, bad, PR_INVALID_SNAPSHOT);
	}
	struct message bad = route();
	hops[1].nh.rtnh_ifindex = 0;
	append(&bad, RTA_MULTIPATH, hops, sizeof(hops));
	check(&p, bad, PR_INVALID_SNAPSHOT);
	bad = route();
	hops[1].nh.rtnh_ifindex = 8;
	hops[1].nh.rtnh_len = 0;
	append(&bad, RTA_MULTIPATH, hops, sizeof(hops));
	check(&p, bad, PR_INVALID_SNAPSHOT);
	return 0;
}
