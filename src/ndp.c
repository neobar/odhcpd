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


static void ndp_netevent_cb(unsigned long event, struct netevent_handler_info *info);
static void resolution_finished(struct interface *iface, struct in6_addr *addr, bool failed);
static void setup_route(struct in6_addr *addr, struct interface *iface, bool add);
static void setup_addr_for_relaying(struct in6_addr *addr, struct interface *iface, bool add);
static void handle_solicit(void *addr, void *data, size_t len,
		struct interface *iface, void *dest);

static struct netevent_handler ndp_netevent_handler = { .cb = ndp_netevent_cb, };

/* Is ifindex the device of a master interface in NDP relay mode, or with
 * ifindex 0, is there any such master? The same device can carry several
 * logical interfaces (e.g. wan and wan6). */
static bool ndp_is_master_dev(int ifindex)
{
	struct interface *c;

	avl_for_each_element(&interfaces, c, avl) {
		if ((!ifindex || c->ifindex == ifindex) &&
		    c->master && c->ndp == MODE_RELAY)
			return true;
	}

	return false;
}

static bool ndp_have_master(void)
{
	return ndp_is_master_dev(0);
}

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

int ndp_setup_interface(struct interface *iface, bool enable)
{
	/* Filter ICMPv6 messages of type neighbor solicitation */
	static const struct sock_filter bpf[] = {
		/* ETH_P_ALL is required to receive locally generated WAN NS. */
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IPV6, 0, 5),
		/* Queue optimization only. ndp_ns_parse validates the packet independently. */
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, offsetof(struct ip6_hdr, ip6_nxt)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (IPPROTO_ICMPV6 << 8) | 255, 0, 3),
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, sizeof(struct ip6_hdr) +
			 offsetof(struct icmp6_hdr, icmp6_type)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ND_NEIGHBOR_SOLICIT << 8, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 0xffffffff),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	static const struct sock_fprog bpf_prog = {
		.len = ARRAY_SIZE(bpf),
		.filter = (struct sock_filter *)bpf,
	};

	int old_master = iface->wan_ns ? iface->ndp_sock_ifindex : 0;
	int ret = 0, procfd;
	bool dump_neigh = false, keep;
	int sndbuf = ndp_send_request(iface->master, iface->ndp_sndbuf_kib);
	char procbuf[64];

	enable = enable && (iface->ndp == MODE_RELAY);

	/*
	 * Keep the existing sockets if the device, master role and send buffer match.
	 * Re-creating them would drop the packets still queued in the old ones.
	 */
	keep = enable && iface->ndp_event.uloop.fd >= 0 && iface->ndp_ping_fd >= 0 &&
	       iface->ndp_sock_ifindex == iface->ifindex &&
	       iface->ndp_sock_sndbuf == sndbuf && iface->ndp_sock_master == iface->master;

	snprintf(procbuf, sizeof(procbuf), "/proc/sys/net/ipv6/conf/%s/proxy_ndp", iface->ifname);
	procfd = open(procbuf, O_WRONLY);

	if (procfd < 0) {
		if (enable || iface->ndp_event.uloop.fd >= 0)
			warn("Cannot open %s: %m", procbuf);
		ret = -1;
		goto out;
	}

	if (enable || iface->ndp_event.uloop.fd >= 0) {
		ssize_t n = write(procfd, enable ? "1\n" : "0\n", 2);
		if (n != 2) {
			warn("Cannot set %s to %d: %s", procbuf, enable,
			     n < 0 ? strerror(errno) : "short write");
			ret = -1;
			if (enable)
				goto out;
		}
	}
	if (keep)
		goto out;

	if (iface->ndp_ping_fd >= 0) {
		close(iface->ndp_ping_fd);
		iface->ndp_ping_fd = -1;
	}

	if (iface->ndp_event.uloop.fd >= 0) {
		uloop_fd_delete(&iface->ndp_event.uloop);
		close(iface->ndp_event.uloop.fd);
		iface->ndp_event.uloop.fd = -1;

		dump_neigh = true;
	}

	if (enable) {
		struct sockaddr_ll ll;
		struct packet_mreq mreq;
		uint16_t protocol = htons(iface->master ? ETH_P_ALL : ETH_P_IPV6);
		struct icmp6_filter filt;
		int val = 2;

		/* Open ICMPv6 socket */
		iface->ndp_ping_fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6);
		if (iface->ndp_ping_fd < 0) {
			error("socket(AF_INET6): %m");
			ret = -1;
			goto out;
		}

		if (sndbuf) {
			int actual = relay_buffer(iface->ndp_ping_fd, SO_SNDBUF, sndbuf);

			if (actual < 0)
				warn("NDP SO_SNDBUF on %s: %m", iface->ifname);
			else if (actual < 2 * sndbuf)
				warn("NDP SO_SNDBUF on %s limited to %d bytes", iface->ifname, actual);
			else
				info("NDP SO_SNDBUF on %s: %d bytes", iface->ifname, actual);
		}

		if (setsockopt(iface->ndp_ping_fd, SOL_SOCKET, SO_BINDTODEVICE,
			       iface->ifname, strlen(iface->ifname)) < 0) {
			error("setsockopt(SO_BINDTODEVICE): %m");
			ret = -1;
			goto out;
		}

		if (setsockopt(iface->ndp_ping_fd, IPPROTO_RAW, IPV6_CHECKSUM,
			       &val, sizeof(val)) < 0) {
			error("setsockopt(IPV6_CHECKSUM): %m");
			ret = -1;
			goto out;
		}

		/* This is required by RFC 4861 */
		val = 255;
		if (setsockopt(iface->ndp_ping_fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS,
			       &val, sizeof(val)) < 0) {
			error("setsockopt(IPV6_MULTICAST_HOPS): %m");
			ret = -1;
			goto out;
		}

		if (setsockopt(iface->ndp_ping_fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS,
			       &val, sizeof(val)) < 0) {
			error("setsockopt(IPV6_UNICAST_HOPS): %m");
			ret = -1;
			goto out;
		}

		/* Filter all packages, we only want to send */
		ICMP6_FILTER_SETBLOCKALL(&filt);
		if (setsockopt(iface->ndp_ping_fd, IPPROTO_ICMPV6, ICMP6_FILTER,
			       &filt, sizeof(filt)) < 0) {
			error("setsockopt(ICMP6_FILTER): %m");
			ret = -1;
			goto out;
		}

		/* Protocol zero prevents cross-interface delivery during setup. */
		iface->ndp_event.uloop.fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (iface->ndp_event.uloop.fd < 0) {
			error("socket(AF_PACKET): %m");
			ret = -1;
			goto out;
		}

		int filtered = ndp_packet_types(iface->ndp_event.uloop.fd, iface->master);
		if (filtered < 0) {
			error("setsockopt(PACKET_RECV_TYPE): %m");
			ret = -1;
			goto out;
		}
		iface->ndp_packet_filter = filtered;

		if (setsockopt(iface->ndp_event.uloop.fd, SOL_SOCKET, SO_ATTACH_FILTER,
			       &bpf_prog, sizeof(bpf_prog))) {
			error("setsockopt(SO_ATTACH_FILTER): %m");
			ret = -1;
			goto out;
		}

		memset(&ll, 0, sizeof(ll));
		ll.sll_family = AF_PACKET;
		ll.sll_ifindex = iface->ifindex;
		ll.sll_protocol = protocol;

		if (bind(iface->ndp_event.uloop.fd, (struct sockaddr*)&ll, sizeof(ll)) < 0) {
			error("bind(): %m");
			ret = -1;
			goto out;
		}

		memset(&mreq, 0, sizeof(mreq));
		mreq.mr_ifindex = iface->ifindex;
		mreq.mr_type = PACKET_MR_ALLMULTI;
		mreq.mr_alen = ETH_ALEN;

		if (setsockopt(iface->ndp_event.uloop.fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
				&mreq, sizeof(mreq)) < 0) {
			error("setsockopt(PACKET_ADD_MEMBERSHIP): %m");
			ret = -1;
			goto out;
		}

		if (iface->master) {
			struct wan_ns *w = calloc(1, sizeof(*w));

			if (!w) {
				error("Cannot allocate WAN NS counters on %s", iface->name);
				ret = -1;
				goto out;
			}
			free(iface->wan_ns);
			iface->wan_ns = w;
		} else {
			free(iface->lan_ns);
			iface->lan_ns = calloc(1, sizeof(*iface->lan_ns));
			if (!iface->lan_ns) {
				error("Cannot allocate LAN NS budget on %s", iface->name);
				ret = -1;
				goto out;
			}
		}
		iface->dad_limit = (struct dad_limit){};
		iface->ndp_event.owner = iface;
		iface->ndp_event.handle_dgram = handle_solicit;
		odhcpd_register(&iface->ndp_event);
		iface->ndp_sock_ifindex = iface->ifindex;
		iface->ndp_sock_sndbuf = sndbuf;
		iface->ndp_sock_master = iface->master;

		/* If we already were enabled dump is unnecessary, if not do dump */
		if (!dump_neigh)
			netlink_dump_neigh_table(false);
		else
			dump_neigh = false;
	}

	if (dump_neigh)
		netlink_dump_neigh_table(true);

 out:
	if (ret < 0) {
		if (iface->ndp_event.uloop.fd >= 0) {
			uloop_fd_delete(&iface->ndp_event.uloop);
			close(iface->ndp_event.uloop.fd);
			iface->ndp_event.uloop.fd = -1;
		}

		if (iface->ndp_ping_fd >= 0) {
			close(iface->ndp_ping_fd);
			iface->ndp_ping_fd = -1;
		}
	}

	/* The previous socket still identifies the affected master on a role
	 * change, teardown or rebind. A lifetime-only reload keeps its MAC. */
	if (old_master && (!enable || ret || !iface->master || old_master != iface->ifindex))
		prime_reset_master(old_master, NULL);
	if (enable && !ret && iface->master && iface->wan_ns) {
		struct wan_ns *w = iface->wan_ns;
		uint8_t mac[6];
		bool valid = !odhcpd_get_mac(iface, mac);
		if (old_master == iface->ifindex &&
		    (!valid || !w->mac_valid || memcmp(mac, w->master_mac, sizeof(mac))))
			prime_reset_master(old_master, NULL);
		if (valid)
			memcpy(w->master_mac, mac, sizeof(mac));
		w->mac_valid = valid;
	}
	if (!enable || ret || iface->master) {
		free(iface->lan_ns);
		iface->lan_ns = NULL;
	}
	if (!enable || ret || !iface->master) {
		free(iface->wan_ns);
		iface->wan_ns = NULL;
	}
	prime_setup(iface, enable && !ret && !ndp_is_master_dev(iface->ifindex));

	if (procfd >= 0)
		close(procfd);

	return ret;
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
				resolution_finished(iface, &info->neigh.dst.in6, add);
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
static void resolution_finished(struct interface *lan, struct in6_addr *addr, bool failed)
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

static void handle_solicit(void *addr, void *data, size_t len,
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
	bool have_master = ndp_have_master();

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
