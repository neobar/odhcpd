/* SPDX-License-Identifier: GPL-2.0-only */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/rtnetlink.h>
#include <linux/neighbour.h>
#include <stdlib.h>
#include <unistd.h>

#include "relay-buffer.h"
#include "ndp-compat.h"
#include "ndp-internal.h"

#define RELAY_REFRESH_MS 10000

static void stop_dump(struct relay_audit *a)
{
	if (a->fd.fd >= 0) {
		uloop_fd_delete(&a->fd);
		close(a->fd.fd);
		a->fd.fd = -1;
	}
}

static void account_write(struct relay_audit *a, bool ok)
{
	enum repair_result result = confirm_write(&a->pending, &a->log, a->rows, ok ? a->count : 0);

	a->verified += result == RESULT_VERIFIED;
	a->missing += result == RESULT_MISSING;
	a->unknown += result == RESULT_UNKNOWN;
}

static void apply_step(struct relay_audit *a, struct prime_entry *e, struct relay_event *ev,
		       time_t now)
{
	unsigned part = ev->part;

	/* Keep the plan for diagnostics. A veto is not a kernel attempt. */
	if (!a->repair)
		ev->reason = "disabled";
	else if (a->dirty)
		ev->reason = "snapshot_changed";
	else if (a->pending.id)
		ev->reason = "write_pending";
	else if (!relay_tracked(a, e, now))
		ev->reason = "untracked";
	else if (!relay_needed(&e->relay, now))
		ev->reason = "no_longer_needed";
	else if (!prime_repair_context(a->lan, a->wan, &a->gateway, &e->addr))
		ev->reason = "context_changed";
	if (ev->reason) {
		ev->result = RESULT_SKIPPED;
		a->guard_blocked++;
		return;
	}
	a->attempts++;
	a->writes_lan += part == RELAY_LAN;
	a->writes_route += part == RELAY_ROUTE;
	a->writes_proxy += part == RELAY_PROXY;
	a->last_write = now;
	e->relay.attempted |= part;
	ev->error = netlink_relay_create(&e->addr, e->mac, part == RELAY_PROXY ? a->wan : a->lan, part);
	if (ev->error) {
		ev->result = RESULT_ERROR;
		a->errors++;
	} else {
		ev->result = RESULT_PENDING;
		a->acks++;
		e->relay.acknowledged |= part;
	}
}

void relay_expired_waiting_lan(struct relay_audit *a, const struct in6_addr *addr,
			       unsigned missing, time_t now)
{
	if (!a || !a->wan || !missing)
		return;
	a->expired_waiting_lan++;
	audit_event_emit(&a->log, (struct relay_event){
		.addr = *addr, .when = now, .kind = RELAY_EXPIRED_WAITING_LAN,
		.missing = missing, .previous = missing, .reason = "client_inactive",
	});
}

static void finish(struct relay_audit *a, bool ok)
{
	time_t now = odhcpd_time();
	bool retry = false;

	stop_dump(a);
	a->failed = !ok;
	account_write(a, ok);
	if (!ok) {
		/* Never turn a partial dump into a missing-neighbor event. */
		a->failures++;
		uloop_timeout_set(&a->timer, 2000);
		return;
	}
	a->scans++;
	for (unsigned i = 0; i < a->cache->count; i++) {
		struct prime_entry *e = &a->cache->entries[i];
		struct relay_state *s = &e->relay;

		if (!relay_tracked(a, e, now))
			continue;
		/* The cache may have moved entries between rtnetlink replies. */
		for (unsigned j = 0; j < a->count; j++) {
			const struct relay_row *r = &a->rows[j];

			if (!IN6_ARE_ADDR_EQUAL(&e->addr, &r->addr) || memcmp(e->mac, r->mac, 6))
				continue;
			unsigned previous = s->missing, acknowledged = s->acknowledged;
			bool requested = s->requested;
			enum relay_transition kind = relay_sample(s, r->present, now);

			a->checks++;
			if (s->missing && !s->requested) {
				if (now - s->since < 4 || (s->reply && now - s->reply < 2))
					retry = true;
				/* A gap may start while the previous Echo is in flight.
				 * Request a fresh LAN check through the ordinary scheduler. */
				if (!s->reply && e->check.stage == VERIFIED)
					e->check.due = now;
			}
			unsigned part;
			bool defer = a->hold || a->dirty || a->last_write == now || a->pending.id;
			enum repair_decision decision = repair_plan(s, now, a->repair, r->blocked, defer, &part);
			if (decision == REPAIR_DEFER)
				retry = true;
			if (kind == RELAY_SAME && decision != REPAIR_APPLY && decision != REPAIR_PREVIEW)
				break;
			struct relay_event ev = {
				.addr = e->addr, .when = now, .kind = kind,
				.missing = s->missing, .previous = previous,
				.decision = decision, .part = part,
			};
			if (decision == REPAIR_APPLY) {
				apply_step(a, e, &ev, now);
				retry = true;
			} else if (decision == REPAIR_PREVIEW) {
				s->previewed |= part;
				a->previews++;
			} else if (decision == REPAIR_BLOCKED) {
				ev.reason = r->blocked ? "kernel_conflict" : "already_attempted";
				a->blocked++;
			}
			uint64_t id = audit_event_emit(&a->log, ev);
			if (ev.result == RESULT_PENDING) {
				a->pending = (struct pending_write){ .id = id, .addr = e->addr, .part = part };
				memcpy(a->pending.mac, e->mac, 6);
			}
			if (kind == RELAY_GAP) {
				a->gaps++;
				a->waits += decision == REPAIR_WAIT;
			} else if (kind == RELAY_NEEDED) {
				a->needed++;
			} else if (kind == RELAY_RESTORED) {
				a->restored++;
				a->restored_after_write += !!acknowledged;
				a->transient += !requested;
			}
			unsigned added = s->missing & ~previous;
			a->missing_lan += !!(added & RELAY_LAN);
			a->missing_route += !!(added & RELAY_ROUTE);
			a->missing_proxy += !!(added & RELAY_PROXY);
			break;
		}
	}
	uloop_timeout_set(&a->timer, a->dirty ? 350 : retry ? 1000 : RELAY_REFRESH_MS);
}

/* A separate, unsubscribed socket prevents audit dumps reaching the normal
 * relay's route installation or proxy cleanup callbacks. GET requests only. */
static bool request_dump(struct relay_audit *a, enum dump_step step)
{
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	struct {
		struct nlmsghdr h;
		union { struct ndmsg nd; struct rtmsg rt; };
		struct rtattr filter;
		uint32_t index;
	} req = { .h = { .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = step + 1 } };

	a->step = step;
	if (step == ROUTE_DUMP) {
		req.h.nlmsg_type = RTM_GETROUTE;
		req.h.nlmsg_len = NLMSG_LENGTH(sizeof(req.rt));
		req.rt.rtm_family = AF_INET6;
		req.rt.rtm_table = RT_TABLE_MAIN;
	} else {
		req.h.nlmsg_type = RTM_GETNEIGH;
		req.h.nlmsg_len = NLMSG_LENGTH(sizeof(req.nd));
		req.nd.ndm_family = AF_INET6;
		/* Strict dumps require NDA_IFINDEX and a zero ndm_ifindex. */
		req.filter.rta_type = NDA_IFINDEX;
		req.filter.rta_len = RTA_LENGTH(sizeof(req.index));
		req.index = step == LAN_DUMP ? a->lan : a->wan;
		req.h.nlmsg_len += RTA_SPACE(sizeof(req.index));
		req.nd.ndm_flags = step == LAN_DUMP ? 0 : NTF_PROXY;
	}
	return sendto(a->fd.fd, &req, req.h.nlmsg_len, MSG_DONTWAIT,
		      (struct sockaddr *)&kernel, sizeof(kernel)) == (ssize_t)req.h.nlmsg_len;
}

static bool parse_row(struct relay_audit *a, struct nlmsghdr *h)
{
	const void *addr = NULL, *mac = NULL;
	struct rtattr *attr;
	int len;
	unsigned part;
	bool blocked = false;

	if (a->step == ROUTE_DUMP) {
		struct rtmsg *rt = NLMSG_DATA(h);
		uint32_t index = 0, metric = 0, table;

		if (h->nlmsg_type != RTM_NEWROUTE || h->nlmsg_len < NLMSG_LENGTH(sizeof(*rt)))
			return false;
		if (rt->rtm_family != AF_INET6 || rt->rtm_dst_len != 128 || rt->rtm_src_len)
			return true;
		table = rt->rtm_table;
		len = RTM_PAYLOAD(h);
		for (attr = RTM_RTA(rt); RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
			unsigned n = RTA_PAYLOAD(attr);
			if (attr->rta_type == RTA_DST && n == 16)
				addr = RTA_DATA(attr);
			else if (attr->rta_type == RTA_OIF && n == 4)
				memcpy(&index, RTA_DATA(attr), 4);
			else if (attr->rta_type == RTA_PRIORITY && n == 4)
				memcpy(&metric, RTA_DATA(attr), 4);
			else if (attr->rta_type == RTA_TABLE && n == 4)
				memcpy(&table, RTA_DATA(attr), 4);
		}
		if (len)
			return false;
		if (table != RT_TABLE_MAIN || metric == 128)
			return true;
		blocked = index != (unsigned)a->lan || rt->rtm_type != RTN_UNICAST;
		part = RELAY_ROUTE;
	} else {
		struct ndmsg *nd = NLMSG_DATA(h);
		bool proxy = a->step == PROXY_DUMP;

		if (h->nlmsg_type != RTM_NEWNEIGH || h->nlmsg_len < NLMSG_LENGTH(sizeof(*nd)))
			return false;
		if (nd->ndm_family != AF_INET6 || nd->ndm_ifindex != (proxy ? a->wan : a->lan) ||
		    !!(nd->ndm_flags & NTF_PROXY) != proxy)
			return true;
		blocked = !proxy && !(nd->ndm_state & (NUD_REACHABLE | NUD_STALE | NUD_DELAY |
						     NUD_PROBE | NUD_PERMANENT));
		len = NLMSG_PAYLOAD(h, sizeof(*nd));
		attr = (struct rtattr *)((char *)nd + NLMSG_ALIGN(sizeof(*nd)));
		for (; RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
			if (attr->rta_type == NDA_DST && RTA_PAYLOAD(attr) == 16)
				addr = RTA_DATA(attr);
			if (attr->rta_type == NDA_LLADDR && RTA_PAYLOAD(attr) == 6)
				mac = RTA_DATA(attr);
		}
		if (len)
			return false;
		part = proxy ? RELAY_PROXY : RELAY_LAN;
	}
	if (!addr)
		return false;
	for (unsigned i = 0; i < a->count; i++) {
		struct relay_row *r = &a->rows[i];

		if (!memcmp(&r->addr, addr, 16)) {
			if (blocked || (part == RELAY_LAN && (!mac || memcmp(mac, r->mac, 6))))
				r->blocked = true;
			else
				r->present |= part;
			break;
		}
	}
	return true;
}

static void dump_failed(struct relay_audit *a, const char *reason, int err)
{
	/* Log once per outage. Keep the latest cause available via ubus. */
	a->last_failure = reason;
	a->last_errno = err;
	a->failed_step = a->step;
	if (!a->failed)
		warn("NDP audit on ifindex %d (%s): %s%s%s", a->lan, ndp_dump_step_name(a->step),
		     reason, err ? ": " : "", err ? strerror(err) : "");
	finish(a, false);
}

static void receive_dump(struct uloop_fd *fd, _o_unused unsigned int events)
{
	struct relay_audit *a = container_of(fd, struct relay_audit, fd);

	for (unsigned batch = 0; batch < 4; batch++) {
		struct sockaddr_nl from = {};
		socklen_t size = sizeof(from);
		uint32_t data[8192];
		ssize_t n = recvfrom(fd->fd, data, sizeof(data), MSG_DONTWAIT | MSG_TRUNC,
				     (struct sockaddr *)&from, &size);
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			return;
		if (n < 0)
			return dump_failed(a, "receive", errno);
		if (n > (ssize_t)sizeof(data))
			return dump_failed(a, "truncated", 0);
		if (!n || from.nl_pid)
			goto fail;
		unsigned left = n;
		for (struct nlmsghdr *h = (void *)data; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
			if (h->nlmsg_seq != a->step + 1)
				return dump_failed(a, "unexpected sequence", 0);
			if (h->nlmsg_flags & NLM_F_DUMP_INTR)
				return dump_failed(a, "interrupted", 0);
			if (h->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *err = NLMSG_DATA(h);
				if (NLMSG_PAYLOAD(h, 0) < sizeof(*err))
					goto fail;
				return dump_failed(a, "kernel error", -err->error);
			}
			if (h->nlmsg_type == NLMSG_DONE) {
				int status = 0;

				if (NLMSG_PAYLOAD(h, 0) >= sizeof(status))
					memcpy(&status, NLMSG_DATA(h), sizeof(status));
				if (status)
					return dump_failed(a, "dump status", -status);
				if (a->step == PROXY_DUMP)
					finish(a, true);
				else if (!request_dump(a, a->step + 1))
					dump_failed(a, "send", errno);
				return;
			}
			if (!parse_row(a, h))
				goto fail;
		}
		if (left)
			goto fail;
	}
	return;
fail:
	dump_failed(a, "invalid message", 0);
}

static void start_dump(struct uloop_timeout *timer)
{
	struct relay_audit *a = container_of(timer, struct relay_audit, timer);
	time_t now = odhcpd_time();

	if (a->fd.fd >= 0)
		return dump_failed(a, "timeout", ETIMEDOUT);
	a->count = 0;
	a->dirty = false;
	for (unsigned i = 0; i < a->cache->count; i++) {
		const struct prime_entry *e = &a->cache->entries[i];

		if (relay_tracked(a, e, now)) {
			struct relay_row *r = &a->rows[a->count++];
			*r = (struct relay_row){ .addr = e->addr };
			memcpy(r->mac, e->mac, 6);
		}
	}
	if (!a->count) {
		account_write(a, false);
		uloop_timeout_set(timer, RELAY_REFRESH_MS);
		return;
	}
	a->step = LAN_DUMP;
	a->fd.fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
	if (a->fd.fd < 0)
		return dump_failed(a, "socket", errno);
	a->rcvbuf = relay_buffer(a->fd.fd, SO_RCVBUF, RTNL_RCVBUF_BYTES);
	/* Older kernels may ignore filters. Keep parse_row checks. */
	a->strict = ndp_strict_dump(a->fd.fd);
	a->unfiltered += !a->strict;
	if (uloop_fd_add(&a->fd, ULOOP_READ))
		return dump_failed(a, "register", errno);
	if (!request_dump(a, LAN_DUMP))
		return dump_failed(a, "send", errno);
	uloop_timeout_set(timer, 2000);
}

struct relay_audit *relay_open(struct prime_cache *cache, int lan, const struct in6_addr *gateway, bool repair)
{
	struct relay_audit *a = calloc(1, sizeof(*a));

	if (a) {
		a->cache = cache;
		a->repair = repair;
		a->lan = lan;
		a->gateway = *gateway;
		a->fd.fd = -1;
		a->fd.cb = receive_dump;
		a->timer.cb = start_dump;
	}
	return a;
}

void relay_close(struct relay_audit *a)
{
	if (!a)
		return;
	uloop_timeout_cancel(&a->timer);
	stop_dump(a);
	free(a);
}

void relay_schedule(struct relay_audit *a)
{
	if (!a || !a->wan)
		return;
	if (a->fd.fd >= 0)
		a->dirty = true;
	else if (!a->timer.pending || uloop_timeout_remaining64(&a->timer) > 350)
		uloop_timeout_set(&a->timer, 350);
}

void relay_hold(struct relay_audit *a, bool hold)
{
	if (!a || a->hold == hold)
		return;
	a->hold = hold;
	if (!hold)
		relay_schedule(a);
}

void relay_wan(struct relay_audit *a, int wan)
{
	if (!a || a->wan == wan)
		return;
	uloop_timeout_cancel(&a->timer);
	stop_dump(a);
	account_write(a, false);
	a->wan = wan;
	a->hold = false;
	for (unsigned i = 0; i < a->cache->count; i++)
		relay_reset(&a->cache->entries[i].relay);
	relay_schedule(a);
}
