/* SPDX-License-Identifier: GPL-2.0-only */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/rtnetlink.h>
#include <linux/neighbour.h>
#include <stdlib.h>
#include <unistd.h>
#include <libubox/uloop.h>
#include "ndp-discovery.h"
#include "relay-buffer.h"
#include "ndp-compat.h"

/* Discovery has no subscription and never feeds the relay learning path. */
struct prime_scan {
	struct uloop_fd fd;
	struct uloop_timeout timeout;
	prime_scan_cb cb;
	void *arg;
	struct prime_path path;
	struct prime_routes routes;
	struct prime_router routers[16];
	unsigned count, seq;
	bool resolved, strict;
};

bool prime_scan_strict(const struct prime_scan *s)
{
	return s->strict;
}

void prime_scan_cancel(struct prime_scan *s)
{
	if (!s)
		return;
	uloop_timeout_cancel(&s->timeout);
	uloop_fd_delete(&s->fd);
	close(s->fd.fd);
	free(s);
}

static void done(struct prime_scan *s, enum prime_reason error)
{
	s->cb(s->arg, error ? NULL : &s->path, error);
	prime_scan_cancel(s);
}

static void timeout(struct uloop_timeout *t)
{
	done(container_of(t, struct prime_scan, timeout), PR_SCAN_TIMEOUT);
}

static bool request(struct prime_scan *s, bool route)
{
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct {
		struct nlmsghdr h;
		union { struct rtmsg rt; struct ndmsg nd; };
		struct rtattr filter;
		uint32_t index;
	} req = { .h = { .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = ++s->seq } };

	if (route) {
		req.h.nlmsg_type = RTM_GETROUTE;
		req.h.nlmsg_len = NLMSG_LENGTH(sizeof(req.rt));
		req.rt.rtm_family = AF_INET6;
		req.rt.rtm_table = RT_TABLE_MAIN;
	} else {
		req.h.nlmsg_type = RTM_GETNEIGH;
		req.h.nlmsg_len = NLMSG_LENGTH(sizeof(req.nd)) + RTA_SPACE(sizeof(req.index));
		req.nd.ndm_family = AF_INET6;
		req.filter.rta_type = NDA_IFINDEX;
		req.filter.rta_len = RTA_LENGTH(sizeof(req.index));
		req.index = s->path.index;
	}
	return sendto(s->fd.fd, &req, req.h.nlmsg_len, MSG_DONTWAIT,
		      (struct sockaddr *)&kernel, sizeof(kernel)) == (ssize_t)req.h.nlmsg_len;
}

static enum prime_reason route_row(struct prime_scan *s, struct nlmsghdr *h)
{
	struct rtmsg *rt = NLMSG_DATA(h);
	struct in6_addr src = {}, hop = {};
	bool multipath = false, has_src = false;
	uint32_t table, index = 0, metric = 0;
	int len;

	if (h->nlmsg_type != RTM_NEWROUTE || h->nlmsg_len < NLMSG_LENGTH(sizeof(*rt)))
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
		else if (a->rta_type == RTA_MULTIPATH)
			multipath = true;
		else if (a->rta_type == RTA_GATEWAY || a->rta_type == RTA_SRC ||
			 a->rta_type == RTA_OIF || a->rta_type == RTA_TABLE || a->rta_type == RTA_PRIORITY)
			return PR_INVALID_SNAPSHOT;
	}
	if (len)
		return PR_INVALID_SNAPSHOT;
	if (table != RT_TABLE_MAIN)
		return PR_NONE;
	if (multipath)
		return PR_MULTIPATH;
	if (!index || (rt->rtm_src_len && !has_src))
		return PR_INVALID_SNAPSHOT;
	if (index != (unsigned)s->path.index)
		return PR_NONE;
	if (rt->rtm_src_len) {
		if (rt->rtm_src_len > 64)
			return PR_SOURCE_SPECIFIC_ROUTE;
		unsigned bits = rt->rtm_src_len, bytes = bits / 8;
		if (memcmp(&src, &s->path.source, bytes) ||
		    (bits % 8 && ((src.s6_addr[bytes] ^ s->path.source.s6_addr[bytes]) >> (8 - bits % 8))))
			return PR_NONE;
	}
	prime_default(&s->routes, &hop, rt->rtm_src_len, metric);
	return PR_NONE;
}

static enum prime_reason neighbor_row(struct prime_scan *s, struct nlmsghdr *h)
{
	struct ndmsg *nd = NLMSG_DATA(h);
	struct in6_addr addr = {};
	const uint8_t *mac = NULL;
	int len;

	if (h->nlmsg_type != RTM_NEWNEIGH || h->nlmsg_len < NLMSG_LENGTH(sizeof(*nd)))
		return PR_INVALID_SNAPSHOT;
	if (nd->ndm_family != AF_INET6 || nd->ndm_ifindex != s->path.index ||
	    (nd->ndm_flags & NTF_PROXY) || !(nd->ndm_flags & NTF_ROUTER) ||
	    !(nd->ndm_state & (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT)))
		return PR_NONE;
	len = NLMSG_PAYLOAD(h, sizeof(*nd));
	for (struct rtattr *a = (void *)(nd + 1); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == NDA_DST && RTA_PAYLOAD(a) == 16)
			memcpy(&addr, RTA_DATA(a), 16);
		else if (a->rta_type == NDA_LLADDR && RTA_PAYLOAD(a) == 6)
			mac = RTA_DATA(a);
		else if (a->rta_type == NDA_DST || a->rta_type == NDA_LLADDR)
			return PR_INVALID_SNAPSHOT;
	}
	if (len)
		return PR_INVALID_SNAPSHOT;
	if (!mac || (mac[0] & 1) || !memcmp(mac, (uint8_t[6]){}, 6))
		return PR_NONE;
	if (IN6_ARE_ADDR_EQUAL(&addr, &s->path.hop)) {
		if (s->resolved && memcmp(s->path.mac, mac, 6))
			return PR_NEXT_HOP_CHANGED;
		memcpy(s->path.mac, mac, 6);
		s->resolved = true;
	} else if (IN6_IS_ADDR_UNSPECIFIED(&s->path.gateway) &&
		   !memcmp(&addr, &s->path.source, 8) &&
		   !IN6_ARE_ADDR_EQUAL(&addr, &s->path.source)) {
		if (s->count == sizeof(s->routers) / sizeof(s->routers[0]))
			return PR_ROUTER_CAPACITY;
		s->routers[s->count].addr = addr;
		memcpy(s->routers[s->count++].mac, mac, 6);
	}
	return PR_NONE;
}

static void advance(struct prime_scan *s)
{
	if (s->seq == 1) {
		if (s->routes.ambiguous)
			return done(s, PR_AMBIGUOUS_DEFAULT);
		if (!s->routes.found || !IN6_IS_ADDR_LINKLOCAL(&s->routes.hop) ||
		    (!IN6_IS_ADDR_UNSPECIFIED(&s->path.hop) &&
		     !IN6_ARE_ADDR_EQUAL(&s->path.hop, &s->routes.hop)))
			return done(s, PR_NO_MATCHING_DEFAULT);
		s->path.hop = s->routes.hop;
		if (!request(s, false))
			done(s, PR_NEIGHBOR_REQUEST_FAILED);
		return;
	}
	if (!s->resolved)
		return done(s, PR_NO_ROUTER_NEIGHBOR);
	done(s, prime_select_gateway(&s->path, s->routers, s->count));
}

static void receive(struct uloop_fd *fd, unsigned int events)
{
	struct prime_scan *s = container_of(fd, struct prime_scan, fd);
	(void)events;
	for (unsigned i = 0; i < 4; i++) {
		struct sockaddr_nl from = {};
		socklen_t size = sizeof(from);
		uint32_t buf[8192];
		ssize_t n = recvfrom(fd->fd, buf, sizeof(buf), MSG_DONTWAIT | MSG_TRUNC,
				     (struct sockaddr *)&from, &size);
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			return;
		if (n <= 0 || n > (ssize_t)sizeof(buf) || from.nl_pid)
			return done(s, PR_SCAN_RECEIVE_FAILED);
		unsigned left = n;
		for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
			if (h->nlmsg_seq != s->seq || (h->nlmsg_flags & NLM_F_DUMP_INTR))
				return done(s, PR_SCAN_INTERRUPTED);
			if (h->nlmsg_type == NLMSG_DONE) {
				int status = 0;
				if (NLMSG_PAYLOAD(h, 0) && NLMSG_PAYLOAD(h, 0) < sizeof(status))
					return done(s, PR_INVALID_SNAPSHOT);
				if (NLMSG_PAYLOAD(h, 0) >= sizeof(status))
					memcpy(&status, NLMSG_DATA(h), sizeof(status));
				if (status)
					return done(s, PR_SCAN_ERROR);
				return advance(s);
			}
			if (h->nlmsg_type == NLMSG_ERROR || h->nlmsg_type == NLMSG_OVERRUN)
				return done(s, PR_SCAN_ERROR);
			enum prime_reason reason = s->seq == 1 ? route_row(s, h) : neighbor_row(s, h);
			if (reason != PR_NONE)
				return done(s, reason);
		}
		if (left)
			return done(s, PR_INVALID_SNAPSHOT);
	}
}

struct prime_scan *prime_scan_start(const struct prime_path *input, prime_scan_cb cb, void *arg)
{
	struct prime_scan *s = calloc(1, sizeof(*s));
	if (!s)
		return NULL;
	s->path = *input;
	s->cb = cb;
	s->arg = arg;
	s->fd.cb = receive;
	s->timeout.cb = timeout;
	s->fd.fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
	if (s->fd.fd < 0) {
		free(s);
		return NULL;
	}
	relay_buffer(s->fd.fd, SO_RCVBUF, RTNL_RCVBUF_BYTES);
	s->strict = ndp_strict_dump(s->fd.fd);
	if (uloop_fd_add(&s->fd, ULOOP_READ) || !request(s, true) ||
	    uloop_timeout_set(&s->timeout, 2000)) {
		prime_scan_cancel(s);
		return NULL;
	}
	return s;
}
