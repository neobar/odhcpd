/**
 * Copyright (C) 2012-2013 Steven Barth <steven@midlink.org>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License v2 as published by
 * the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 */

#include <arpa/inet.h>
#include <linux/neighbour.h>
#include "ndp-internal.h"

/* Is ifindex the device of a master interface in NDP relay mode, or with
 * ifindex 0, is there any such master? The same device can carry several
 * logical interfaces (e.g. wan and wan6). */
bool ndp_is_master_dev(int ifindex)
{
	struct interface *c;

	avl_for_each_element(&interfaces, c, avl) {
		if ((!ifindex || c->ifindex == ifindex) &&
		    c->master && c->ndp == MODE_RELAY)
			return true;
	}

	return false;
}

/* Use rtnetlink to modify kernel routes */
static void setup_route(struct in6_addr *addr, struct interface *iface, bool add)
{
	char ipbuf[INET6_ADDRSTRLEN];

	inet_ntop(AF_INET6, addr, ipbuf, sizeof(ipbuf));
	debug("%s about %s%s on %s",
	      (add) ? "Learning" : "Forgetting",
	      iface->learn_routes ? "proxy routing for " : "",
	      ipbuf, iface->name);

	if (iface->learn_routes)
		netlink_setup_route(addr, 128, iface->ifindex, NULL, 1024, add);
}

static void setup_addr_for_relaying(struct in6_addr *addr, struct interface *iface, bool add)
{
	struct interface *c;
	char ipbuf[INET6_ADDRSTRLEN];
	bool have_master = ndp_is_master_dev(0);

	inet_ntop(AF_INET6, addr, ipbuf, sizeof(ipbuf));

	/* With a master, addresses are only proxied there (downstream hosts
	 * reach everything else via the router); without one, between all
	 * relay interfaces as before */
	avl_for_each_element(&interfaces, c, avl) {
		if (iface == c || c->ndp != MODE_RELAY || (have_master && !c->master))
			continue;

		if (netlink_setup_proxy_neigh(addr, c->ifindex, add)) {
			if (add)
				error("Failed to add proxy neighbour entry %s on %s",
				      ipbuf, c->name);
		} else
			debug("%s proxy neighbour entry %s on %s",
			      add ? "Added" : "Deleted", ipbuf, c->name);
	}
}

static void ndp_netevent_cb(unsigned long event, struct netevent_handler_info *info)
{
	struct interface *iface = info->iface;
	bool add = true;

	if (!iface || iface->ndp == MODE_DISABLED)
		return;

	/* RTM_NEWADDR also reports lifetime renewals. Only the refreshed
	 * address list can tell us whether a master's /64 disappeared. */
	switch (event) {
	case NETEV_ADDR6LIST_CHANGE:
		if (iface->master && iface->ndp == MODE_RELAY)
			prime_reset_master(iface->ifindex, iface);
		break;
	case NETEV_IFINDEX_CHANGE:
		if (iface->wan_ns)
			prime_reset_master(iface->ndp_sock_ifindex, NULL);
		if (iface->prime)
			prime_reset_lan(iface->prime, NDP_RESET_INTERFACE);
		break;
	case NETEV_ADDR6_DEL:
		add = false;
		netlink_dump_neigh_table(false);
		_o_fallthrough;
	case NETEV_ADDR6_ADD:
		/* Only addresses downstream are relayed to the master */
		if (ndp_is_master_dev(iface->ifindex))
			break;

		if (add && iface->prime)
			ndp_flight_end(&iface->prime->flights, &info->addr.in6, ndp_flight_ms(), false);
		setup_addr_for_relaying(&info->addr.in6, iface, add);
		break;
	case NETEV_NEIGH6_DEL:
		add = false;
		_o_fallthrough;
	case NETEV_NEIGH6_ADD:
		if (info->neigh.flags & NTF_PROXY) {
			if (add) {
				netlink_setup_proxy_neigh(&info->neigh.dst.in6, iface->ifindex, false);
				setup_route(&info->neigh.dst.in6, iface, false);
				netlink_dump_neigh_table(false);
			}
			break;
		}

		/* Neighbours on the master are reached via its on-link prefix.
		 * Learning them would add a /128 route via the master for an
		 * address that lives downstream whenever something upstream
		 * answers a solicitation for it (e.g. an upstream ND proxy). */
		if (ndp_is_master_dev(iface->ifindex))
			break;

		if (!add || (info->neigh.state & NUD_FAILED)) {
			if (info->neigh.notification)
				ndp_resolution_finished(iface, &info->neigh.dst.in6, add);
			prime_observe(iface, &info->neigh.dst.in6, NULL, PRIME_LOST);
		}

		if (add &&
		    !(info->neigh.state &
		      (NUD_REACHABLE|NUD_STALE|NUD_DELAY|NUD_PROBE|NUD_PERMANENT|NUD_NOARP)))
			break;

		if (add)
			prime_observe(iface, &info->neigh.dst.in6, info->neigh.mac, PRIME_NEIGHBOR);
		setup_addr_for_relaying(&info->neigh.dst.in6, iface, add);
		setup_route(&info->neigh.dst.in6, iface, add);

		if (!add)
			netlink_dump_neigh_table(false);
		break;
	default:
		break;
	}
}

struct netevent_handler ndp_netevent_handler = { .cb = ndp_netevent_cb, };
