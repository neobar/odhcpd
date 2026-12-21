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

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <errno.h>

#include <fcntl.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <net/ethernet.h>
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <netpacket/packet.h>

#include <linux/filter.h>
#include <linux/neighbour.h>

#include "dhcpv6.h"
#include "odhcpd.h"
#include "ndp-prime.h"
#include "relay-buffer.h"
#include "ndp-compat.h"
#include "ndp-wan.h"
#include "ndp-ns.h"
#include "ndp-internal.h"

/* Aggregate across interfaces without retaining interface pointers on reload. */
static unsigned long probe_attempts, probe_errors;

static void report_probes(struct uloop_timeout *timer)
{
	if (probe_attempts)
		info("NDP probes: attempts=%lu send_errors=%lu", probe_attempts, probe_errors);

	probe_attempts = probe_errors = 0;
	uloop_timeout_set(timer, 600000);
}

static struct uloop_timeout probe_report = { .cb = report_probes };

uint32_t ndp_probe_cookie[2];

/* Initialize NDP-proxy */
int ndp_init(void)
{
	int ret = 0;

	odhcpd_urandom(ndp_probe_cookie, sizeof(ndp_probe_cookie));
	if (netlink_add_netevent_handler(&ndp_netevent_handler) < 0) {
		error("Failed to add ndp netevent handler");
		ret = -1;
	} else {
		uloop_timeout_set(&probe_report, 600000);
	}

	return ret;
}

/* Send an ICMP-ECHO. This is less for actually pinging but for the
 * neighbor cache to be kept up-to-date. */
static bool ping6(struct in6_addr *addr,
		struct interface *iface)
{
	struct sockaddr_in6 dest = { .sin6_family = AF_INET6, .sin6_addr = *addr , };
	struct icmp6_hdr echo = { .icmp6_type = ICMP6_ECHO_REQUEST };
	struct iovec iov[] = {
		{ .iov_base = &echo, .iov_len = sizeof(echo) },
		{ .iov_base = ndp_probe_cookie, .iov_len = sizeof(ndp_probe_cookie) },
	};
	char ipbuf[INET6_ADDRSTRLEN];

	inet_ntop(AF_INET6, addr, ipbuf, sizeof(ipbuf));
	debug("Pinging for %s on %s", ipbuf, iface->name);

	netlink_setup_route(addr, 128, iface->ifindex, NULL, 128, true);

	/* Use link-local address as source for RFC 4861 compliance and macOS compatibility */
	++probe_attempts;
	bool sent = odhcpd_try_send_with_src(iface->ndp_ping_fd, &dest, iov, ARRAY_SIZE(iov), iface) >= 0;
	if (!sent)
		++probe_errors;

	netlink_setup_route(addr, 128, iface->ifindex, NULL, 128, false);
	return sent;
}

/* Send a Neighbor Advertisement. */
static bool send_na(struct in6_addr *to_addr,
		struct interface *iface, struct in6_addr *for_addr,
		const uint8_t *mac)
{
	struct sockaddr_in6 dest = { .sin6_family = AF_INET6, .sin6_addr = *to_addr };
	char pbuf[sizeof(struct nd_neighbor_advert) + sizeof(struct nd_opt_hdr) + 6];
	struct nd_neighbor_advert *adv = (struct nd_neighbor_advert*)pbuf;
	struct nd_opt_hdr *opt = (struct nd_opt_hdr*) &pbuf[sizeof(struct nd_neighbor_advert)];
	struct iovec iov = { .iov_base = &pbuf, .iov_len = sizeof(pbuf) };
	char ipbuf[INET6_ADDRSTRLEN];

	memset(pbuf, 0, sizeof(pbuf));
	adv->nd_na_hdr = (struct icmp6_hdr) {
		.icmp6_type = ND_NEIGHBOR_ADVERT,
		.icmp6_dataun.icmp6_un_data32 = { ND_NA_FLAG_SOLICITED }
	};
	adv->nd_na_target = *for_addr;
	*opt = (struct nd_opt_hdr) { .nd_opt_type = ND_OPT_TARGET_LINKADDR, .nd_opt_len = 1 };
	memcpy(&pbuf[sizeof(struct nd_neighbor_advert) + sizeof(struct nd_opt_hdr)], mac, 6);

	inet_ntop(AF_INET6, to_addr, ipbuf, sizeof(ipbuf));
	debug("Answering NS to %s on %s", ipbuf, iface->ifname);

	/* Use link-local address as source for RFC 4861 compliance and macOS compatibility */
	return odhcpd_try_send_with_src(iface->ndp_ping_fd, &dest, &iov, 1, iface) >= 0;
}

/* Restrict the new local TX path to addresses on the shared link. */
static bool local_target(struct interface *master, const struct in6_addr *target)
{
	struct interface *iface;
	bool onlink = false;

	avl_for_each_element(&interfaces, iface, avl) {
		for (size_t i = 0; i < iface->addr6_len; i++) {
			const struct odhcpd_ipaddr *ip = &iface->addr6[i];

			if (IN6_ARE_ADDR_EQUAL(target, &ip->addr.in6))
				return false;
			if (iface == master && ip->prefix_len && ip->prefix_len <= 128 &&
			    !odhcpd_bmemcmp(target, &ip->addr.in6, ip->prefix_len))
				onlink = true;
		}
	}
	return onlink;
}

/* Each AF_PACKET socket sees its own copy. Pick one relay per device,
 * preferring the master regardless of logical interface ordering. */
static bool relay_owner(const struct interface *iface)
{
	struct interface *c, *first = NULL;

	avl_for_each_element(&interfaces, c, avl) {
		if (c->ndp != MODE_RELAY || c->ifindex != iface->ifindex)
			continue;
		if (c->master)
			return c == iface;
		if (!first && c->ndp_event.uloop.fd >= 0)
			first = c;
	}
	return first == iface;
}

static bool unknown_target(struct interface *master, struct interface *lan,
			   const struct in6_addr *addr)
{
	struct prime_observer *obs = lan->prime;

	if (!obs || obs->ifindex != lan->ifindex || obs->cache.count == PRIME_CAPACITY ||
	    !prime_eligible(addr))
		return false;
	for (unsigned i = 0; i < obs->cache.count; i++)
		if (IN6_ARE_ADDR_EQUAL(&obs->cache.entries[i].addr, addr))
			return false;
	return prime_on_master(master, addr);
}

/* Consume at most one previously admitted request on a live FAILED
 * transition. Do not arm a flight for this send or react to dump rows. */
void ndp_resolution_finished(struct interface *lan, struct in6_addr *addr, bool failed)
{
	struct interface *master;
	if (!lan->prime)
		return;
	struct ndp_flights *f = &lan->prime->flights;
	int index = ndp_flight_end(f, addr, ndp_flight_ms(), failed);
	if (!index || lan->external || lan->master || !relay_owner(lan))
		return;
	avl_for_each_element(&interfaces, master, avl) {
		if (master->ifindex != index || !master->master || !master->wan_ns ||
		    master->external || !relay_owner(master) || !unknown_target(master, lan, addr))
			continue;
		f->retries++;
		master->wan_ns->in.probes++;
		if (!ping6(addr, lan))
			master->wan_ns->in.errors++;
		break;
	}
}

void ndp_handle_solicit(void *addr, void *data, size_t len,
		struct interface *iface, _o_unused void *dest)
{
	struct ndp_ns ns;
	struct sockaddr_ll *ll = addr;
	struct interface *c;
	char ipbuf[INET6_ADDRSTRLEN];
	uint8_t mac[6];
	struct wan_ns *w = iface->wan_ns;
	bool tx = ll->sll_pkttype == PACKET_OUTGOING;
	struct lan_limit *lan = iface->lan_ns;

	if (!tx && ll->sll_pkttype != PACKET_HOST && ll->sll_pkttype != PACKET_MULTICAST)
		return;
	if (iface->ndp != MODE_RELAY || (!w && !lan) || (tx && !w) || !relay_owner(iface))
		return;
	if (w) {
		if (tx)
			w->tx++;
		else
			w->rx++;
	}
	if (ll->sll_halen != sizeof(mac) || ndp_ns_parse(data, len, &ns) != NS_OK ||
	    odhcpd_get_mac(iface, mac)) {
		if (w)
			w->invalid++;
		else
			lan->invalid++;
		return;
	}
	struct in6_addr *target = &ns.target;
	bool is_self_sent = !memcmp(ll->sll_addr, mac, sizeof(mac));
	if ((iface->external && !ns.is_dad) || IN6_IS_ADDR_LINKLOCAL(target) ||
	    (is_self_sent && !iface->master)) {
		if (w) {
			if (tx)
				w->tx_filtered++;
			else
				w->ignored++;
		}
		return;
	}

	bool global = !tx && !ns.multicast && !ns.is_dad && !IN6_IS_ADDR_LINKLOCAL(&ns.source);
	if (w && global)
		w->unicast_global++;
	if (global && is_self_sent) {
		if (w)
			w->global_rejected++;
		return;
	}

	if (w) {
		if (tx) {
			if (!is_self_sent || ns.is_dad || !local_target(iface, target)) {
				w->tx_filtered++;
				return;
			}
			if (ns.multicast)
				w->tx_multicast++;
			else
				w->tx_unicast++;
		} else if (ns.is_dad) {
			w->dad++;
		} else if (ns.multicast) {
			w->multicast++;
		} else if (!global) {
			w->unicast_ll++;
		}
	}

	/* Local evidence remains useful even when fan-out is suppressed. */
	if (iface->prime && ns.is_dad)
		prime_observe(iface, target, ll->sll_addr, PRIME_DAD);

	uint64_t now = ndp_flight_ms();
	struct wan_budget *budget;
	bool probe;

	if (ns.is_dad) {
		budget = &iface->dad_limit.budget;
		probe = dad_admit(&iface->dad_limit, target, now);
	} else if (w) {
		budget = tx ? &w->out : &w->in;
		probe = wan_admit(w, tx, target, now);
	} else {
		budget = &lan->budget;
		probe = lan_admit(lan, target, now);
	}

	inet_ntop(AF_INET6, target, ipbuf, sizeof(ipbuf));
	debug("Got a NS for %s on %s", ipbuf, iface->name);

	/* Look for the target downstream. Probing the master would only
	 * teach us about upstream neighbours, which are not relayed. */
	avl_for_each_element(&interfaces, c, avl) {
		if (probe && iface->ifindex != c->ifindex && c->ndp == MODE_RELAY &&
		    !c->master && (ns.is_dad || !c->external) && relay_owner(c)) {
			bool track = ndp_flight_candidate(&ns, w != NULL, tx) &&
				     unknown_target(iface, c, target);
			if (track && ndp_flight_join(&c->prime->flights, c->ifindex, iface->ifindex,
						     target, now, netlink_incomplete))
				continue;

			bool sent = ping6(target, c);
			if (track && sent)
				ndp_flight_start(&c->prime->flights, iface->ifindex, target, now);
			budget->probes++;
			if (!sent)
				budget->errors++;
		}
	}

	/* Proxy answers are independent of the downstream probe budget. */
	if (tx || ns.multicast || is_self_sent || ns.is_dad)
		return;

	int proxy = netlink_get_interface_proxy_neigh(iface->ifindex, target);
	if (proxy == 1) {
		bool sent = send_na(&ns.source, iface, target, mac);

		if (w && global) {
			if (sent)
				w->global_na_sent++;
			else
				w->global_na_errors++;
		}
	} else if (w && global) {
		if (proxy < 0)
			w->global_lookup_errors++;
		else
			w->global_no_proxy++;
	}
}
