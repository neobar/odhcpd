/**
 * Copyright (C) 2017 Hans Dedecker <dedeckeh@gmail.com>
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

#include <errno.h>
#include <string.h>

#include <linux/netlink.h>
#include <linux/if_addr.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>

#include <netlink/msg.h>
#include <netlink/socket.h>
#include <netlink/attr.h>

#include <arpa/inet.h>
#include <libubox/list.h>

#include "odhcpd.h"
#include "relay-buffer.h"
#include "ndp-prime.h"
#include "ndp-integrity.h"

struct event_socket {
	struct odhcpd_event ev;
	struct nl_sock *sock;
	unsigned long overruns;
	struct uloop_timeout resync;
};

static void resync_neighbors(struct uloop_timeout *timer);
static void handle_rtnl_event(struct odhcpd_event *ev);
static int cb_rtnl_valid(struct nl_msg *msg, void *arg);
static void catch_rtnl_err(struct odhcpd_event *e, int error);
static struct nl_sock *create_socket(int protocol);

static struct nl_sock *rtnl_socket = NULL;
struct list_head netevent_handler_list = LIST_HEAD_INIT(netevent_handler_list);
static struct event_socket rtnl_event = {
	.ev = {
		.uloop = {.fd = - 1, },
		.handle_dgram = NULL,
		.handle_error = catch_rtnl_err,
		.recv_msgs = handle_rtnl_event,
	},
	.sock = NULL,
	.resync = { .cb = resync_neighbors },
};

/* Shut down and free netlink sockets/registration. Safe to call multiple times. */
static void netlink_shutdown(void)
{
	uloop_timeout_cancel(&rtnl_event.resync);

	/* Deregister event and free the event socket */
	if (rtnl_event.sock) {
		odhcpd_deregister(&rtnl_event.ev);

		if (rtnl_event.ev.uloop.fd >= 0) {
			close(rtnl_event.ev.uloop.fd);
			rtnl_event.ev.uloop.fd = -1;
		}

		nl_socket_free(rtnl_event.sock);
		rtnl_event.sock = NULL;
	}

	/* Free the primary rtnl socket */
	if (rtnl_socket) {
		nl_socket_free(rtnl_socket);
		rtnl_socket = NULL;
	}
}

int netlink_init(void)
{
	rtnl_socket = create_socket(NETLINK_ROUTE);
	if (!rtnl_socket) {
		error("Unable to open nl socket: %m");
		goto err;
	}

	rtnl_event.sock = create_socket(NETLINK_ROUTE);
	if (!rtnl_event.sock) {
		error("Unable to open nl event socket: %m");
		goto err;
	}

	rtnl_event.ev.uloop.fd = nl_socket_get_fd(rtnl_event.sock);

	/* Only tune the multicast listener, not the request/reply socket. */
	int actual = relay_buffer(rtnl_event.ev.uloop.fd, SO_RCVBUF, RTNL_RCVBUF_BYTES);
	if (actual < 0)
		warn("Route netlink SO_RCVBUF: %m");
	else if (actual < 2 * RTNL_RCVBUF_BYTES)
		warn("Route netlink SO_RCVBUF limited to %d bytes", actual);
	else
		info("Route netlink SO_RCVBUF: %d bytes", actual);

	nl_socket_disable_seq_check(rtnl_event.sock);

	nl_socket_modify_cb(rtnl_event.sock, NL_CB_VALID, NL_CB_CUSTOM,
			cb_rtnl_valid, NULL);

	/* Receive IPv4 address, IPv6 address, IPv6 routes and neighbor events */
	if (nl_socket_add_memberships(rtnl_event.sock, RTNLGRP_IPV4_IFADDR,
				RTNLGRP_IPV6_IFADDR, RTNLGRP_IPV6_ROUTE,
				RTNLGRP_NEIGH, RTNLGRP_LINK, 0))
		goto err;

	if (odhcpd_register(&rtnl_event.ev)) {
		error("Cannot register route netlink listener: %m");
		goto err;
	}

	atexit(netlink_shutdown);

	return 0;

err:
	netlink_shutdown();

	return -1;
}


int netlink_add_netevent_handler(struct netevent_handler *handler)
{
	if (!handler->cb)
		return -1;

	list_add(&handler->head, &netevent_handler_list);

	return 0;
}

static void call_netevent_handler_list(unsigned long event, struct netevent_handler_info *info)
{
	struct netevent_handler *handler;

	list_for_each_entry(handler, &netevent_handler_list, head)
		handler->cb(event, info);
}

static void handle_rtnl_event(struct odhcpd_event *e)
{
	struct event_socket *ev_sock = container_of(e, struct event_socket, ev);

	errno = 0;
	int ret = nl_recvmsgs_default(ev_sock->sock);

	/* libnl-tiny also maps recvmsg ENOBUFS to NLE_NOMEM. */
	if (ret == -NLE_MSG_OVERFLOW || ret == -NLE_MSG_TRUNC ||
	    (ret == -NLE_NOMEM && errno == ENOBUFS))
		catch_rtnl_err(e, ENOBUFS);
}

static void refresh_iface_addr4(int ifindex)
{
	struct odhcpd_ipaddr *oaddrs4 = NULL;
	struct interface *iface;
	ssize_t oaddrs4_cnt = netlink_get_interface_addrs(ifindex, false, &oaddrs4);
	bool change = false;

	if (oaddrs4_cnt < 0)
		return;

	avl_for_each_element(&interfaces, iface, avl) {
		struct netevent_handler_info event_info;

		if (iface->ifindex != ifindex)
			continue;

		memset(&event_info, 0, sizeof(event_info));
		event_info.iface = iface;
		event_info.addrs_old.addrs = iface->oaddrs4;
		event_info.addrs_old.len = iface->oaddrs4_cnt;

		if (!change) {
			change = oaddrs4_cnt != (ssize_t)iface->oaddrs4_cnt;
			for (ssize_t i = 0; !change && i < oaddrs4_cnt; i++) {
				if (oaddrs4[i].addr.in.s_addr != iface->oaddrs4[i].addr.in.s_addr)
					change = true;
			}
		}

		iface->oaddrs4 = oaddrs4;
		iface->oaddrs4_cnt = oaddrs4_cnt;

		if (change)
			call_netevent_handler_list(NETEV_ADDRLIST_CHANGE, &event_info);

		free(event_info.addrs_old.addrs);

		if (!oaddrs4_cnt)
			continue;

		oaddrs4 = malloc(oaddrs4_cnt * sizeof(*oaddrs4));
		if (!oaddrs4)
			break;

		memcpy(oaddrs4, iface->oaddrs4, oaddrs4_cnt * sizeof(*oaddrs4));
	}

	free(oaddrs4);
}

static void refresh_iface_addr6(int ifindex)
{
	struct odhcpd_ipaddr *oaddrs6 = NULL;
	struct interface *iface;
	ssize_t oaddrs6_cnt = netlink_get_interface_addrs(ifindex, true, &oaddrs6);
	time_t now = odhcpd_time();
	bool change = false;

	if (oaddrs6_cnt < 0)
		return;

	avl_for_each_element(&interfaces, iface, avl) {
		struct netevent_handler_info event_info;

		if (iface->ifindex != ifindex)
			continue;

		memset(&event_info, 0, sizeof(event_info));
		event_info.iface = iface;
		event_info.addrs_old.addrs = iface->addr6;
		event_info.addrs_old.len = iface->addr6_len;

		if (!change) {
			change = oaddrs6_cnt != (ssize_t)iface->addr6_len;
			for (ssize_t i = 0; !change && i < oaddrs6_cnt; ++i) {
				if (!IN6_ARE_ADDR_EQUAL(&oaddrs6[i].addr.in6, &iface->addr6[i].addr.in6) ||
				    oaddrs6[i].prefix_len != iface->addr6[i].prefix_len ||
				    (oaddrs6[i].preferred_lt > (uint32_t)now) != (iface->addr6[i].preferred_lt > (uint32_t)now) ||
				    oaddrs6[i].valid_lt < iface->addr6[i].valid_lt || oaddrs6[i].preferred_lt < iface->addr6[i].preferred_lt)
					change = true;
			}
		}

		iface->addr6 = oaddrs6;
		iface->addr6_len = oaddrs6_cnt;

		if (change)
			call_netevent_handler_list(NETEV_ADDR6LIST_CHANGE, &event_info);

		free(event_info.addrs_old.addrs);

		if (!oaddrs6_cnt)
			continue;

		oaddrs6 = malloc(oaddrs6_cnt * sizeof(*oaddrs6));
		if (!oaddrs6)
			break;

		memcpy(oaddrs6, iface->addr6, oaddrs6_cnt * sizeof(*oaddrs6));
	}

	free(oaddrs6);
}

static int handle_rtm_link(struct nlmsghdr *hdr)
{
	struct ifinfomsg *ifi = nlmsg_data(hdr);
	struct nlattr *nla[__IFLA_MAX];
	struct interface *iface;
	struct netevent_handler_info event_info;
	const char *ifname;

	memset(&event_info, 0, sizeof(event_info));

	if (!nlmsg_valid_hdr(hdr, sizeof(*ifi)) || ifi->ifi_family != AF_UNSPEC)
		return NL_SKIP;

	nlmsg_parse(hdr, sizeof(*ifi), nla, __IFLA_MAX - 1, NULL);
	if (!nla[IFLA_IFNAME])
		return NL_SKIP;

	ifname = nla_get_string(nla[IFLA_IFNAME]);

	avl_for_each_element(&interfaces, iface, avl) {
		if (strcmp(iface->ifname, ifname))
			continue;

		iface->ifflags = ifi->ifi_flags;

		/* store current MTU if available */
		if (nla[IFLA_MTU]) {
			iface->if_mtu = nla_get_u32(nla[IFLA_MTU]);
			debug("Netlink setting interface '%s' if_mtu MTU to %d",
					iface->name, iface->if_mtu);
		}

		/*
		 * Assume for link event of the same index, that link changed
		 * and reload services to enable or disable them based on the
		 * RUNNING state of the interface.
		 */
		if (iface->ifindex == ifi->ifi_index) {
			reload_services(iface);
			continue;
		}

		iface->ifindex = ifi->ifi_index;
		event_info.iface = iface;
		call_netevent_handler_list(NETEV_IFINDEX_CHANGE, &event_info);
	}

	return NL_OK;
}

static int handle_rtm_route(struct nlmsghdr *hdr, bool add)
{
	struct rtmsg *rtm = nlmsg_data(hdr);
	struct nlattr *nla[__RTA_MAX];
	struct interface *iface;
	struct netevent_handler_info event_info;
	int ifindex = 0;

	if (!nlmsg_valid_hdr(hdr, sizeof(*rtm)) || rtm->rtm_family != AF_INET6)
		return NL_SKIP;

	nlmsg_parse(hdr, sizeof(*rtm), nla, __RTA_MAX - 1, NULL);

	memset(&event_info, 0, sizeof(event_info));
	event_info.rt.dst_len = rtm->rtm_dst_len;

	if (nla[RTA_DST])
		nla_memcpy(&event_info.rt.dst, nla[RTA_DST],
				sizeof(event_info.rt.dst));

	if (nla[RTA_OIF])
		ifindex = nla_get_u32(nla[RTA_OIF]);

	if (!hdr->nlmsg_seq && !rtm->rtm_dst_len)
		prime_default_changed(hdr);

	if (rtm->rtm_dst_len == 128 && nla[RTA_DST] &&
	    (!nla[RTA_PRIORITY] || nla_get_u32(nla[RTA_PRIORITY]) != 128))
		prime_dirty(ifindex, &event_info.rt.dst.in6);

	if (nla[RTA_GATEWAY])
		nla_memcpy(&event_info.rt.gateway, nla[RTA_GATEWAY],
				sizeof(event_info.rt.gateway));

	avl_for_each_element(&interfaces, iface, avl) {
		if (ifindex && iface->ifindex != ifindex)
			continue;

		event_info.iface = ifindex ? iface : NULL;
		call_netevent_handler_list(add ? NETEV_ROUTE6_ADD : NETEV_ROUTE6_DEL,
						&event_info);
	}

	return NL_OK;
}

static int handle_rtm_addr(struct nlmsghdr *hdr, bool add)
{
	struct ifaddrmsg *ifa = nlmsg_data(hdr);
	struct nlattr *nla[__IFA_MAX];
	struct interface *iface;
	struct netevent_handler_info event_info;
	char buf[INET6_ADDRSTRLEN];
	bool linklocal_left = false;

	if (!nlmsg_valid_hdr(hdr, sizeof(*ifa)) ||
			(ifa->ifa_family != AF_INET6 &&
			 ifa->ifa_family != AF_INET))
		return NL_SKIP;

	memset(&event_info, 0, sizeof(event_info));

	nlmsg_parse(hdr, sizeof(*ifa), nla, __IFA_MAX - 1, NULL);

	if (ifa->ifa_family == AF_INET6) {
		if (!nla[IFA_ADDRESS])
			return NL_SKIP;

		nla_memcpy(&event_info.addr, nla[IFA_ADDRESS], sizeof(event_info.addr));

		if (IN6_IS_ADDR_MULTICAST(&event_info.addr))
			return NL_SKIP;

		inet_ntop(AF_INET6, &event_info.addr, buf, sizeof(buf));

		/* Another link-local address of the device can still be in place */
		if (!add && IN6_IS_ADDR_LINKLOCAL(&event_info.addr))
			linklocal_left = netlink_has_linklocal(ifa->ifa_index);

		avl_for_each_element(&interfaces, iface, avl) {
			if (iface->ifindex != (int)ifa->ifa_index)
				continue;

			if (IN6_IS_ADDR_LINKLOCAL(&event_info.addr))
				iface->cached_linklocal_valid = false;

			if (!add && IN6_IS_ADDR_LINKLOCAL(&event_info.addr))
				iface->have_link_local = linklocal_left;

			if (add && IN6_IS_ADDR_LINKLOCAL(&event_info.addr)) {
				if (!(ifa->ifa_flags & IFA_F_TENTATIVE))
					iface->have_link_local = true;
				continue;
			}

			debug("Netlink %s %s on %s", add ? "newaddr" : "deladdr",
			      buf, iface->name);

			event_info.iface = iface;
			call_netevent_handler_list(add ? NETEV_ADDR6_ADD : NETEV_ADDR6_DEL,
							&event_info);
		}

		if (add && IN6_IS_ADDR_LINKLOCAL(&event_info.addr))
			return NL_SKIP;

		refresh_iface_addr6(ifa->ifa_index);
	} else {
		if (!nla[IFA_LOCAL])
			return NL_SKIP;

		nla_memcpy(&event_info.addr, nla[IFA_LOCAL], sizeof(event_info.addr));

		inet_ntop(AF_INET, &event_info.addr, buf, sizeof(buf));

		avl_for_each_element(&interfaces, iface, avl) {
			if (iface->ifindex != (int)ifa->ifa_index)
				continue;

			debug("Netlink %s %s on %s", add ? "newaddr" : "deladdr",
			      buf, iface->name);

			event_info.iface = iface;
			call_netevent_handler_list(add ? NETEV_ADDR_ADD : NETEV_ADDR_DEL,
							&event_info);
		}

		refresh_iface_addr4(ifa->ifa_index);
	}

	return NL_OK;
}

static int handle_rtm_neigh(struct nlmsghdr *hdr, bool add)
{
	struct ndmsg *ndm = nlmsg_data(hdr);
	struct nlattr *nla[__NDA_MAX];
	struct interface *iface;
	struct netevent_handler_info event_info;
	char buf[INET6_ADDRSTRLEN];

	if (!nlmsg_valid_hdr(hdr, sizeof(*ndm)) ||
			ndm->ndm_family != AF_INET6)
		return NL_SKIP;

	nlmsg_parse(hdr, sizeof(*ndm), nla, __NDA_MAX - 1, NULL);
	if (!nla[NDA_DST])
		return NL_SKIP;

	memset(&event_info, 0, sizeof(event_info));

	if (nla[NDA_LLADDR] && nla_len(nla[NDA_LLADDR]) == 6)
		nla_memcpy(event_info.neigh.mac, nla[NDA_LLADDR], 6);
	nla_memcpy(&event_info.neigh.dst, nla[NDA_DST], sizeof(event_info.neigh.dst));

	if (IN6_IS_ADDR_LINKLOCAL(&event_info.neigh.dst)) {
		if (!(ndm->ndm_flags & NTF_PROXY))
			prime_router(ndm->ndm_ifindex, &event_info.neigh.dst.in6,
				     event_info.neigh.mac, add && (ndm->ndm_state &
				     (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT)));
		return NL_SKIP;
	}
	if (IN6_IS_ADDR_MULTICAST(&event_info.neigh.dst))
		return NL_SKIP;

	if (!hdr->nlmsg_seq)
		prime_dirty(ndm->ndm_ifindex, &event_info.neigh.dst.in6);
	inet_ntop(AF_INET6, &event_info.neigh.dst, buf, sizeof(buf));

	avl_for_each_element(&interfaces, iface, avl) {
		if (iface->ifindex != ndm->ndm_ifindex)
			continue;

		debug("Netlink %s %s on %s", add ? "newneigh" : "delneigh",
		      buf, iface->name);

		event_info.iface = iface;
		event_info.neigh.state = ndm->ndm_state;
		event_info.neigh.notification = !hdr->nlmsg_seq;
		event_info.neigh.flags = ndm->ndm_flags;

		call_netevent_handler_list(add ? NETEV_NEIGH6_ADD : NETEV_NEIGH6_DEL,
						&event_info);
	}

	return NL_OK;
}

/* Handler for neighbor cache entries from the kernel. This is our source
 * to learn and unlearn hosts on interfaces. */
static int cb_rtnl_valid(struct nl_msg *msg, _o_unused void *arg)
{
	struct nlmsghdr *hdr = nlmsg_hdr(msg);
	int ret = NL_SKIP;
	bool add = false;

	switch (hdr->nlmsg_type) {
	case RTM_NEWLINK:
		ret = handle_rtm_link(hdr);
		break;

	case RTM_NEWROUTE:
		add = true;
		_o_fallthrough;
	case RTM_DELROUTE:
		ret = handle_rtm_route(hdr, add);
		break;

	case RTM_NEWADDR:
		add = true;
		_o_fallthrough;
	case RTM_DELADDR:
		ret = handle_rtm_addr(hdr, add);
		break;

	case RTM_NEWNEIGH:
		add = true;
		_o_fallthrough;
	case RTM_DELNEIGH:
		ret = handle_rtm_neigh(hdr, add);
		break;

	default:
		break;
	}

	return ret;
}

/* Separate the two dumps: only one can be in flight per netlink socket.
 * Replay usable downstream entries, never the proxy cleanup dump. */
static void resync_neighbors(_o_unused struct uloop_timeout *timer)
{
	netlink_dump_neigh_table(false);
}

static void catch_rtnl_err(struct odhcpd_event *e, int error)
{
	struct event_socket *ev_sock = container_of(e, struct event_socket, ev);

	if (!error)
		return;
	/* SO_ERROR was consumed by the event loop. Keep the listener
	 * registered and coalesce resyncs even for non-overflow errors. */
	prime_netlink_loss();
	if (error == ENOBUFS)
		ev_sock->overruns++;
	prime_dirty(0, NULL);
	if (!ev_sock->resync.pending) {
		warn("Route netlink: %s (overruns: %lu), refreshing IPv6 state",
		     strerror(error), ev_sock->overruns);
		netlink_dump_addr_table(true);
		uloop_timeout_set(&ev_sock->resync, 500);
	}
}

static struct nl_sock *create_socket(int protocol)
{
	struct nl_sock *nl_sock;

	nl_sock = nl_socket_alloc();
	if (!nl_sock)
		goto err;

	if (nl_connect(nl_sock, protocol) < 0)
		goto err;

	return nl_sock;

err:
	if (nl_sock)
		nl_socket_free(nl_sock);

	return NULL;
}


struct addr_info {
	int ifindex;
	int af;
	struct odhcpd_ipaddr **oaddrs;
	bool pending;
	ssize_t ret;
};


static int cb_addr_valid(struct nl_msg *msg, void *arg)
{
	struct addr_info *ctxt = (struct addr_info *)arg;
	struct odhcpd_ipaddr *oaddrs;
	struct nlmsghdr *hdr = nlmsg_hdr(msg);
	struct ifaddrmsg *ifa;
	struct nlattr *nla[__IFA_MAX], *nla_addr = NULL;

	if (hdr->nlmsg_type != RTM_NEWADDR)
		return NL_SKIP;

	ifa = NLMSG_DATA(hdr);
	if (ifa->ifa_scope != RT_SCOPE_UNIVERSE ||
			(ctxt->af != ifa->ifa_family) ||
			(ctxt->ifindex && ifa->ifa_index != (unsigned)ctxt->ifindex))
		return NL_SKIP;

	nlmsg_parse(hdr, sizeof(*ifa), nla, __IFA_MAX - 1, NULL);

	switch (ifa->ifa_family) {
	case AF_INET6:
		if (nla[IFA_ADDRESS])
			nla_addr = nla[IFA_ADDRESS];
		break;

	case AF_INET:
		if (nla[IFA_LOCAL])
			nla_addr = nla[IFA_LOCAL];
		break;

	default:
		break;
	}
	if (!nla_addr)
		return NL_SKIP;

	oaddrs = realloc(*(ctxt->oaddrs), sizeof(*oaddrs) * (ctxt->ret + 1));
	if (!oaddrs)
		return NL_SKIP;

	memset(&oaddrs[ctxt->ret], 0, sizeof(oaddrs[ctxt->ret]));
	oaddrs[ctxt->ret].prefix_len = ifa->ifa_prefixlen;

	if (ifa->ifa_family == AF_INET) {
		/* ifa_prefixlen is 0..32. A /0 prefix turns "32 - prefix" into a
		 * 32-bit shift on a 32-bit type, which is undefined behaviour;
		 * compute the host mask in 64-bit and truncate so /0 yields a
		 * zero netmask as expected. */
		uint32_t host_bits = (uint32_t)((1ULL << (32 - ifa->ifa_prefixlen)) - 1);
		oaddrs[ctxt->ret].netmask = htonl(~host_bits);
	}

	nla_memcpy(&oaddrs[ctxt->ret].addr, nla_addr, sizeof(oaddrs[ctxt->ret].addr));

	if (nla[IFA_BROADCAST])
		nla_memcpy(&oaddrs[ctxt->ret].broadcast, nla[IFA_BROADCAST],
			   sizeof(oaddrs[ctxt->ret].broadcast));

	if (nla[IFA_CACHEINFO]) {
		struct ifa_cacheinfo *ifc = nla_data(nla[IFA_CACHEINFO]);

		oaddrs[ctxt->ret].preferred_lt = ifc->ifa_prefered;
		oaddrs[ctxt->ret].valid_lt = ifc->ifa_valid;
	}

	if (ifa->ifa_flags & IFA_F_DEPRECATED)
		oaddrs[ctxt->ret].preferred_lt = 0;

	if (ifa->ifa_family == AF_INET6 &&
	    ifa->ifa_flags & IFA_F_TENTATIVE)
		oaddrs[ctxt->ret].tentative = true;

	ctxt->ret++;
	*(ctxt->oaddrs) = oaddrs;

	return NL_OK;
}


static int cb_addr_finish(_o_unused struct nl_msg *msg, void *arg)
{
	struct addr_info *ctxt = (struct addr_info *)arg;

	ctxt->pending = false;

	return NL_STOP;
}


static int cb_addr_error(_o_unused struct sockaddr_nl *nla, struct nlmsgerr *err,
		void *arg)
{
	struct addr_info *ctxt = (struct addr_info *)arg;

	ctxt->pending = false;
	ctxt->ret = err->error;

	return NL_STOP;
}


static int prefix_cmp(const void *va, const void *vb)
{
	const struct odhcpd_ipaddr *a = va, *b = vb;

	if (a->prefix_len != b->prefix_len)
		return a->prefix_len < b->prefix_len ? 1 : -1;

	if (ntohl(a->addr.in.s_addr) == ntohl(b->addr.in.s_addr))
		return 0;

	return ntohl(a->addr.in.s_addr) < ntohl(b->addr.in.s_addr) ? 1 : -1;
}


/* compare IPv6 prefixes */
static int prefix6_cmp(const void *va, const void *vb)
{
	const struct odhcpd_ipaddr *a = va, *b = vb;
	uint32_t a_pref_lt = IN6_IS_ADDR_ULA(&a->addr.in6) ? 1 : a->preferred_lt;
	uint32_t b_pref_lt = IN6_IS_ADDR_ULA(&b->addr.in6) ? 1 : b->preferred_lt;
	return (a_pref_lt < b_pref_lt) ? 1 : (a_pref_lt > b_pref_lt) ? -1 : 0;
}


/* Detect all IPv[46]-addresses currently assigned to the given interface */
ssize_t netlink_get_interface_addrs(int ifindex, bool v6, struct odhcpd_ipaddr **oaddrs)
{
	struct nl_msg *msg;
	struct ifaddrmsg ifa = {
		.ifa_family = v6? AF_INET6: AF_INET,
		.ifa_prefixlen = 0,
		.ifa_flags = 0,
		.ifa_scope = 0,
		.ifa_index = ifindex,
	};
	struct nl_cb *cb = nl_cb_alloc(NL_CB_DEFAULT);
	struct addr_info ctxt = {
		.ifindex = ifindex,
		.af = v6? AF_INET6: AF_INET,
		.oaddrs = oaddrs,
		.ret = 0,
		.pending = true,
	};

	if (!cb) {
		ctxt.ret = -1;
		goto out;
	}

	msg = nlmsg_alloc_simple(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP);

	if (!msg) {
		ctxt.ret = - 1;
		goto out;
	}

	nlmsg_append(msg, &ifa, sizeof(ifa), 0);

	nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, cb_addr_valid, &ctxt);
	nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, cb_addr_finish, &ctxt);
	nl_cb_err(cb, NL_CB_CUSTOM, cb_addr_error, &ctxt);

	ctxt.ret = nl_send_auto_complete(rtnl_socket, msg);
	if (ctxt.ret < 0)
		goto free;

	ctxt.ret = 0;
	while (ctxt.pending)
		nl_recvmsgs(rtnl_socket, cb);

	if (ctxt.ret <= 0)
		goto free;

	time_t now = odhcpd_time();
	struct odhcpd_ipaddr *oaddr = *oaddrs;

	qsort(oaddr, ctxt.ret, sizeof(*oaddr), v6 ? prefix6_cmp : prefix_cmp);

	for (ssize_t i = 0; i < ctxt.ret; ++i) {
		if (oaddr[i].preferred_lt < UINT32_MAX - now)
			oaddr[i].preferred_lt += now;

		if (oaddr[i].valid_lt < UINT32_MAX - now)
			oaddr[i].valid_lt += now;
	}

free:
	nlmsg_free(msg);
out:
	nl_cb_put(cb);

	return ctxt.ret;
}


static int cb_linklocal_valid(struct nl_msg *msg, void *arg)
{
	struct addr_info *ctxt = (struct addr_info *)arg;
	struct odhcpd_ipaddr *oaddrs;
	struct nlmsghdr *hdr = nlmsg_hdr(msg);
	struct ifaddrmsg *ifa;
	struct nlattr *nla[__IFA_MAX], *nla_addr = NULL;
	struct in6_addr addr;

	if (hdr->nlmsg_type != RTM_NEWADDR)
		return NL_SKIP;

	ifa = NLMSG_DATA(hdr);
	if (ifa->ifa_scope != RT_SCOPE_LINK ||
			(ctxt->af != ifa->ifa_family) ||
			(ctxt->ifindex && ifa->ifa_index != (unsigned)ctxt->ifindex))
		return NL_SKIP;

	nlmsg_parse(hdr, sizeof(*ifa), nla, __IFA_MAX - 1, NULL);

	switch (ifa->ifa_family) {
	case AF_INET6:
		if (nla[IFA_ADDRESS])
			nla_addr = nla[IFA_ADDRESS];
		break;

	default:
		break;
	}
	if (!nla_addr)
		return NL_SKIP;

	nla_memcpy(&addr, nla_addr, sizeof(addr));

	if (!IN6_IS_ADDR_LINKLOCAL(&addr))
		return NL_SKIP;

	oaddrs = realloc(*(ctxt->oaddrs), sizeof(*oaddrs) * (ctxt->ret + 1));
	if (!oaddrs)
		return NL_SKIP;

	memset(&oaddrs[ctxt->ret], 0, sizeof(oaddrs[ctxt->ret]));
	memcpy(&oaddrs[ctxt->ret].addr, &addr, sizeof(oaddrs[ctxt->ret].addr));

	if (ifa->ifa_flags & IFA_F_TENTATIVE)
		oaddrs[ctxt->ret].tentative = true;

	ctxt->ret++;
	*(ctxt->oaddrs) = oaddrs;

	return NL_OK;
}


static int cb_linklocal_finish(_o_unused struct nl_msg *msg, void *arg)
{
	struct addr_info *ctxt = (struct addr_info *)arg;

	ctxt->pending = false;

	return NL_STOP;
}


static int cb_linklocal_error(_o_unused struct sockaddr_nl *nla, struct nlmsgerr *err,
		void *arg)
{
	struct addr_info *ctxt = (struct addr_info *)arg;

	ctxt->pending = false;
	ctxt->ret = err->error;

	return NL_STOP;
}


/* Detect link-local IPv6-addresses currently assigned to the given interface */
ssize_t netlink_get_interface_linklocal(int ifindex, struct odhcpd_ipaddr **oaddrs)
{
	struct nl_msg *msg;
	struct ifaddrmsg ifa = {
		.ifa_family = AF_INET6,
		.ifa_prefixlen = 0,
		.ifa_flags = 0,
		.ifa_scope = 0,
		.ifa_index = ifindex,
	};
	struct nl_cb *cb = nl_cb_alloc(NL_CB_DEFAULT);
	struct addr_info ctxt = {
		.ifindex = ifindex,
		.af = AF_INET6,
		.oaddrs = oaddrs,
		.ret = 0,
		.pending = true,
	};

	if (!cb) {
		ctxt.ret = -1;
		goto out;
	}

	msg = nlmsg_alloc_simple(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP);

	if (!msg) {
		ctxt.ret = - 1;
		goto out;
	}

	nlmsg_append(msg, &ifa, sizeof(ifa), 0);

	nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, cb_linklocal_valid, &ctxt);
	nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, cb_linklocal_finish, &ctxt);
	nl_cb_err(cb, NL_CB_CUSTOM, cb_linklocal_error, &ctxt);

	ctxt.ret = nl_send_auto_complete(rtnl_socket, msg);
	if (ctxt.ret < 0)
		goto free;

	ctxt.ret = 0;
	while (ctxt.pending)
		nl_recvmsgs(rtnl_socket, cb);

	if (ctxt.ret <= 0)
		goto free;

free:
	nlmsg_free(msg);
out:
	nl_cb_put(cb);

	return ctxt.ret;
}

bool netlink_has_linklocal(int ifindex)
{
	struct odhcpd_ipaddr *oaddrs = NULL;
	ssize_t oaddrs_cnt = netlink_get_interface_linklocal(ifindex, &oaddrs);
	bool found = false;

	for (ssize_t i = 0; i < oaddrs_cnt && !found; i++)
		found = !oaddrs[i].tentative;

	free(oaddrs);

	return found;
}


struct neigh_info {
	int ifindex;
	bool pending;
	const struct in6_addr *addr;
	int ret;
};


static int cb_proxy_neigh_valid(struct nl_msg *msg, void *arg)
{
	struct neigh_info *ctxt = (struct neigh_info *)arg;
	struct nlmsghdr *hdr = nlmsg_hdr(msg);
	struct ndmsg *ndm;
	struct nlattr *nla_dst;

	if (hdr->nlmsg_type != RTM_NEWNEIGH)
		return NL_SKIP;

	ndm = NLMSG_DATA(hdr);
	if (ndm->ndm_family != AF_INET6 ||
			(ctxt->ifindex && ndm->ndm_ifindex != ctxt->ifindex))
		return NL_SKIP;

	if (!(ndm->ndm_flags & NTF_PROXY))
		return NL_SKIP;

	nla_dst = nlmsg_find_attr(hdr, sizeof(*ndm), NDA_DST);
	if (!nla_dst)
		return NL_SKIP;

	if (nla_memcmp(nla_dst,ctxt->addr, 16) == 0)
		ctxt->ret = 1;

	return NL_OK;
}


static int cb_proxy_neigh_finish(_o_unused struct nl_msg *msg, void *arg)
{
	struct neigh_info *ctxt = (struct neigh_info *)arg;

	ctxt->pending = false;

	return NL_STOP;
}


static int cb_proxy_neigh_error(_o_unused struct sockaddr_nl *nla, struct nlmsgerr *err,
		void *arg)
{
	struct neigh_info *ctxt = (struct neigh_info *)arg;

	ctxt->pending = false;
	ctxt->ret = err->error;

	return NL_STOP;
}

/* Detect an IPV6-address proxy neighbor for the given interface */
int netlink_get_interface_proxy_neigh(int ifindex, const struct in6_addr *addr)
{
	struct nl_msg *msg;
	struct ndmsg ndm = {
		.ndm_family = AF_INET6,
		.ndm_flags = NTF_PROXY,
		.ndm_ifindex = ifindex,
	};
	struct nl_cb *cb = nl_cb_alloc(NL_CB_DEFAULT);
	struct neigh_info ctxt = {
		.ifindex = ifindex,
		.addr = addr,
		.ret = 0,
		.pending = true,
	};

	if (!cb) {
		ctxt.ret = -1;
		goto out;
	}

	msg = nlmsg_alloc_simple(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_MATCH);

	if (!msg) {
		ctxt.ret = -1;
		goto out;
	}

	nlmsg_append(msg, &ndm, sizeof(ndm), 0);
	nla_put(msg, NDA_DST, sizeof(*addr), addr);

	nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, cb_proxy_neigh_valid, &ctxt);
	nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, cb_proxy_neigh_finish, &ctxt);
	nl_cb_err(cb, NL_CB_CUSTOM, cb_proxy_neigh_error, &ctxt);

	ctxt.ret = nl_send_auto_complete(rtnl_socket, msg);
	if (ctxt.ret < 0)
		goto free;

	while (ctxt.pending)
		nl_recvmsgs(rtnl_socket, cb);

free:
	nlmsg_free(msg);
out:
	nl_cb_put(cb);

	return ctxt.ret;
}


/* Exclusive creation: never replace a binding that appeared since the dump. */
int netlink_relay_create(const struct in6_addr *addr, const uint8_t *mac,
			 int index, unsigned part)
{
	int flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
	struct nl_msg *msg;
	int ret = -1;

	if (index <= 0 || (part != RELAY_LAN && part != RELAY_ROUTE && part != RELAY_PROXY))
		return -1;
	msg = nlmsg_alloc_simple(part == RELAY_ROUTE ? RTM_NEWROUTE : RTM_NEWNEIGH, flags);
	if (!msg)
		return -1;
	if (part == RELAY_ROUTE) {
		struct rtmsg rt = {
			.rtm_family = AF_INET6, .rtm_dst_len = 128, .rtm_table = RT_TABLE_MAIN,
			.rtm_protocol = RTPROT_STATIC, .rtm_scope = RT_SCOPE_LINK,
			.rtm_type = RTN_UNICAST,
		};

		if (nlmsg_append(msg, &rt, sizeof(rt), 0) < 0 ||
		    nla_put(msg, RTA_DST, sizeof(*addr), addr) < 0 ||
		    nla_put_u32(msg, RTA_OIF, index) < 0 ||
		    nla_put_u32(msg, RTA_PRIORITY, 1024) < 0)
			goto out;
	} else {
		struct ndmsg nd = {
			.ndm_family = AF_INET6, .ndm_ifindex = index,
			.ndm_flags = part == RELAY_PROXY ? NTF_PROXY : 0,
			.ndm_state = part == RELAY_LAN ? NUD_STALE : 0,
		};

		if (nlmsg_append(msg, &nd, sizeof(nd), 0) < 0 ||
		    nla_put(msg, NDA_DST, sizeof(*addr), addr) < 0 ||
		    (part == RELAY_LAN && nla_put(msg, NDA_LLADDR, 6, mac) < 0))
			goto out;
	}
	ret = nl_send_auto_complete(rtnl_socket, msg);
	if (ret >= 0)
		ret = nl_wait_for_ack(rtnl_socket);
out:
	nlmsg_free(msg);
	return ret;
}

int netlink_setup_route(const struct in6_addr *addr, const int prefixlen,
		const int ifindex, const struct in6_addr *gw,
		const uint32_t metric, const bool add)
{
	struct nl_msg *msg;
	struct rtmsg rtm = {
		.rtm_family = AF_INET6,
		.rtm_dst_len = prefixlen,
		.rtm_src_len = 0,
		.rtm_table = RT_TABLE_MAIN,
		.rtm_protocol = (add ? RTPROT_STATIC : RTPROT_UNSPEC),
		.rtm_scope = (add ? (gw ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK) : RT_SCOPE_NOWHERE),
		.rtm_type = (add ? RTN_UNICAST : RTN_UNSPEC),
	};
	int ret = 0;

	msg = nlmsg_alloc_simple(add ? RTM_NEWROUTE : RTM_DELROUTE,
					add ? NLM_F_CREATE | NLM_F_REPLACE : 0);
	if (!msg)
		return -1;

	nlmsg_append(msg, &rtm, sizeof(rtm), 0);

	nla_put(msg, RTA_DST, sizeof(*addr), addr);
	nla_put_u32(msg, RTA_OIF, ifindex);
	nla_put_u32(msg, RTA_PRIORITY, metric);

	if (gw)
		nla_put(msg, RTA_GATEWAY, sizeof(*gw), gw);

	ret = nl_send_auto_complete(rtnl_socket, msg);
	nlmsg_free(msg);

	if (ret < 0)
		return ret;

	return nl_wait_for_ack(rtnl_socket);
}


int netlink_setup_proxy_neigh(const struct in6_addr *addr,
		const int ifindex, const bool add)
{
	struct nl_msg *msg;
	struct ndmsg ndm = {
		.ndm_family = AF_INET6,
		.ndm_flags = NTF_PROXY,
		.ndm_ifindex = ifindex,
	};
	int ret = 0, flags = NLM_F_REQUEST;

	if (add)
		flags |= NLM_F_REPLACE | NLM_F_CREATE;

	msg = nlmsg_alloc_simple(add ? RTM_NEWNEIGH : RTM_DELNEIGH, flags);
	if (!msg)
		return -1;

	nlmsg_append(msg, &ndm, sizeof(ndm), 0);

	nla_put(msg, NDA_DST, sizeof(*addr), addr);

	ret = nl_send_auto_complete(rtnl_socket, msg);
	nlmsg_free(msg);

	if (ret < 0)
		return ret;

	return nl_wait_for_ack(rtnl_socket);
}


int netlink_setup_addr(struct odhcpd_ipaddr *oaddr,
		       const int ifindex, const bool v6, const bool add)
{
	struct nl_msg *msg;
	struct ifaddrmsg ifa = {
		.ifa_family = v6 ? AF_INET6 : AF_INET,
		.ifa_prefixlen = oaddr->prefix_len,
		.ifa_flags = 0,
		.ifa_scope = 0,
		.ifa_index = ifindex,
	};
	int ret = 0, flags = NLM_F_REQUEST;

	if (add)
		flags |= NLM_F_REPLACE | NLM_F_CREATE;

	msg = nlmsg_alloc_simple(add ? RTM_NEWADDR : RTM_DELADDR, 0);
	if (!msg)
		return -1;

	nlmsg_append(msg, &ifa, sizeof(ifa), flags);
	nla_put(msg, IFA_LOCAL, v6 ? 16 : 4, &oaddr->addr);
	if (v6) {
		struct ifa_cacheinfo cinfo = {
			.ifa_prefered = 0xffffffffU,
			.ifa_valid = 0xffffffffU,
			.cstamp = 0,
			.tstamp = 0,
		};
		time_t now = odhcpd_time();

		if (oaddr->preferred_lt) {
			int64_t preferred_lt = oaddr->preferred_lt - now;
			if (preferred_lt < 0)
				preferred_lt = 0;
			else if (preferred_lt > UINT32_MAX)
				preferred_lt = UINT32_MAX;

			cinfo.ifa_prefered = preferred_lt;
		}

		if (oaddr->valid_lt) {
			int64_t valid_lt = oaddr->valid_lt - now;
			if (valid_lt <= 0) {
				nlmsg_free(msg);
				return -1;
			}
			else if (valid_lt > UINT32_MAX)
				valid_lt = UINT32_MAX;

			cinfo.ifa_valid = valid_lt;
		}

		nla_put(msg, IFA_CACHEINFO, sizeof(cinfo), &cinfo);

		nla_put_u32(msg, IFA_FLAGS, IFA_F_NOPREFIXROUTE);
	} else {
		if (oaddr->broadcast.s_addr)
			nla_put_u32(msg, IFA_BROADCAST, oaddr->broadcast.s_addr);
	}

	ret = nl_send_auto_complete(rtnl_socket, msg);
	nlmsg_free(msg);

	if (ret < 0)
		return ret;

	return nl_wait_for_ack(rtnl_socket);
}

/* A single lookup can run alongside a dump. Its RTM_NEWNEIGH reply
 * follows the same state and MAC validation as a kernel notification. */
void netlink_query_router(int ifindex, const struct in6_addr *hop)
{
	struct ndmsg nd = { .ndm_family = AF_INET6, .ndm_ifindex = ifindex };
	struct nl_msg *msg;

	if (!rtnl_event.sock || ifindex <= 0 || !IN6_IS_ADDR_LINKLOCAL(hop))
		return;
	msg = nlmsg_alloc_simple(RTM_GETNEIGH, NLM_F_REQUEST);
	if (!msg) {
		warn("Cannot allocate NDP next-hop query for ifindex %d", ifindex);
		return;
	}
	int ret = nlmsg_append(msg, &nd, sizeof(nd), 0);
	if (ret >= 0)
		ret = nla_put(msg, NDA_DST, sizeof(*hop), hop);
	if (ret >= 0)
		ret = nl_send_auto_complete(rtnl_event.sock, msg);
	if (ret < 0)
		warn("NDP next-hop query on ifindex %d: %s (%d)", ifindex, nl_geterror(ret), ret);
	nlmsg_free(msg);
}

void netlink_dump_neigh_table(const bool proxy)
{
	struct nl_msg *msg;
	struct ndmsg ndm = {
		.ndm_family = AF_INET6,
		.ndm_flags = proxy ? NTF_PROXY : 0,
	};

	msg = nlmsg_alloc_simple(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP);
	if (!msg)
		return;

	nlmsg_append(msg, &ndm, sizeof(ndm), 0);

	nl_send_auto_complete(rtnl_event.sock, msg);

	nlmsg_free(msg);
}

void netlink_dump_addr_table(const bool v6)
{
	struct nl_msg *msg;
	struct ifaddrmsg ifa = {
		.ifa_family = v6 ? AF_INET6 : AF_INET,
	};

	msg = nlmsg_alloc_simple(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP);
	if (!msg)
		return;

	nlmsg_append(msg, &ifa, sizeof(ifa), 0);

	nl_send_auto_complete(rtnl_event.sock, msg);

	nlmsg_free(msg);
}

/* Exact, non-dumping lookup. A private nonblocking socket keeps missing
 * replies or late errors out of the event and route mutation sockets. */
int netlink_incomplete(int index, const struct in6_addr *target)
{
	static int fd = -1;
	static uint32_t seq;
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct {
		struct nlmsghdr h;
		struct ndmsg nd;
		struct rtattr attr;
		struct in6_addr dst;
	} req = {
		.h = { .nlmsg_type = RTM_GETNEIGH, .nlmsg_flags = NLM_F_REQUEST,
		       .nlmsg_len = sizeof(req), .nlmsg_seq = ++seq },
		.nd = { .ndm_family = AF_INET6, .ndm_ifindex = index },
		.attr = { .rta_type = NDA_DST, .rta_len = RTA_LENGTH(sizeof(*target)) },
		.dst = *target,
	};
	uint32_t buf[512];
	struct nlmsghdr *h = (void *)buf;
	socklen_t len = sizeof(kernel);

	if (fd < 0) {
		fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
		if (fd < 0)
			return -1;
	}
	if (sendto(fd, &req, sizeof(req), 0, (void *)&kernel, len) != (ssize_t)sizeof(req))
		goto error;
	ssize_t n = recvfrom(fd, buf, sizeof(buf), MSG_TRUNC, (void *)&kernel, &len);
	if (n < (ssize_t)sizeof(*h) || n > (ssize_t)sizeof(buf) || kernel.nl_pid ||
	    h->nlmsg_len != (unsigned)n || h->nlmsg_seq != seq)
		goto error;
	/* A neighbor can disappear between admission and lookup. A matching
	 * negative answer is conclusive for this request and is never cached. */
	if (h->nlmsg_type == NLMSG_ERROR && nlmsg_valid_hdr(h, sizeof(struct nlmsgerr))) {
		const struct nlmsgerr *err = NLMSG_DATA(h);
		if (err->error == -ENOENT || err->error == -ESRCH)
			return 0;
	}
	if (h->nlmsg_type != RTM_NEWNEIGH || !nlmsg_valid_hdr(h, sizeof(struct ndmsg)))
		goto error;

	struct ndmsg *nd = NLMSG_DATA(h);
	struct nlattr *dst = nlmsg_find_attr(h, sizeof(*nd), NDA_DST);
	if (nd->ndm_family != AF_INET6 || nd->ndm_ifindex != index ||
	    (nd->ndm_flags & NTF_PROXY) || !dst || nla_memcmp(dst, target, sizeof(*target)))
		goto error;
	return nd->ndm_state == NUD_INCOMPLETE;
error:
	close(fd);
	fd = -1;
	return -1;
}
