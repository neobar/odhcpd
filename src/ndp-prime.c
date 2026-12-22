/* SPDX-License-Identifier: GPL-2.0-only */
#include <arpa/inet.h>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <netinet/ip6.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "ndp-internal.h"

enum address_scope { PREFIX_ABSENT, LOCAL_ADDRESS, ON_LINK };

static enum address_scope address_scope(const struct in6_addr *addr)
{
	struct interface *iface;
	bool matched = false;

	avl_for_each_element(&interfaces, iface, avl) {
		for (size_t i = 0; i < iface->addr6_len; i++) {
			const struct odhcpd_ipaddr *ip = &iface->addr6[i];

			if (IN6_ARE_ADDR_EQUAL(&ip->addr.in6, addr))
				return LOCAL_ADDRESS;
			if (iface->master && iface->ndp == MODE_RELAY &&
			    ip->prefix_len == 64 && !memcmp(addr, &ip->addr.in6, 8))
				matched = true;
		}
	}
	return matched ? ON_LINK : PREFIX_ABSENT;
}

bool prime_eligible(const struct in6_addr *addr)
{
	return address_scope(addr) == ON_LINK;
}

bool prime_on_master(const struct interface *master, const struct in6_addr *target)
{
	time_t now = odhcpd_time();
	for (size_t i = 0; i < master->addr6_len; i++) {
		const struct odhcpd_ipaddr *ip = &master->addr6[i];
		if (ip->prefix_len == 64 && !ip->tentative &&
		    ip->preferred_lt > (uint32_t)now && !memcmp(target, &ip->addr.in6, 8))
			return true;
	}
	return false;
}

void prime_reset_lan(struct prime_observer *obs, enum ndp_reset_reason reason)
{
	ndp_flight_reset(&obs->flights, &obs->iface->flight_resets, reason,
			 ndp_flight_ms(), 0, NULL, NULL);
}

void prime_reset_master(int index, const struct interface *remaining)
{
	struct interface *lan;
	uint64_t now = ndp_flight_ms();

	if (index <= 0)
		return;
	avl_for_each_element(&interfaces, lan, avl)
		if (lan->prime)
			ndp_flight_reset(&lan->prime->flights, &lan->flight_resets,
					 remaining ? NDP_RESET_PREFIX : NDP_RESET_INTERFACE,
					 now, index, remaining ? prime_on_master : NULL, remaining);
}

void prime_netlink_loss(void)
{
	struct interface *iface;

	avl_for_each_element(&interfaces, iface, avl)
		if (iface->prime)
			prime_reset_lan(iface->prime, NDP_RESET_NETLINK);
}

/* Local addresses must not be retained as clients. */
static bool refresh_scope(struct prime_entry *e, time_t now)
{
	enum address_scope scope = address_scope(&e->addr);

	return scope != LOCAL_ADDRESS && prime_prefix_update(e, scope == ON_LINK, now);
}

/* Only changes concerning a tracked client can start a new dump. */
void prime_dirty(int index, const struct in6_addr *addr)
{
	struct interface *iface;

	avl_for_each_element(&interfaces, iface, avl) {
		struct prime_observer *obs = iface->prime;

		if (!obs || !obs->audit || (index && index != obs->wan && index != obs->ifindex))
			continue;
		if (!addr) {
			relay_schedule(obs->audit);
			continue;
		}
		for (unsigned i = 0; i < obs->cache.count; i++) {
			const struct prime_entry *e = &obs->cache.entries[i];

			if (IN6_ARE_ADDR_EQUAL(addr, &e->addr) && prime_active(e, odhcpd_time())) {
				relay_schedule(obs->audit);
				break;
			}
		}
	}
}

bool prime_send_echo(struct prime_observer *obs, int index, const uint8_t *mac,
		      const struct in6_addr *source, const struct in6_addr *gateway,
		      uint8_t *token)
{
	struct sockaddr_ll dst = {
		.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IPV6),
		.sll_ifindex = index, .sll_halen = 6,
	};
	uint8_t p[56] = { [0] = 0x60, [5] = 16, [6] = 58, [7] = 64, [40] = ICMP6_ECHO_REQUEST };

	memcpy(dst.sll_addr, mac, 6);
	memcpy(p + 8, source, 16);
	memcpy(p + 24, gateway, 16);
	odhcpd_urandom(token, 12);
	memcpy(p + 44, token, 12);
	uint16_t sum = verify_checksum(p, sizeof(p));
	p[42] = sum >> 8;
	p[43] = sum;
	return sendto(obs->probe.fd, p, sizeof(p), MSG_DONTWAIT, (struct sockaddr *)&dst,
		      sizeof(dst)) == (ssize_t)sizeof(p);
}

static bool send_check(struct prime_observer *obs, struct prime_entry *e, bool echo)
{
	if (echo)
		return prime_send_echo(obs, obs->wan, obs->router, &e->addr, &obs->gateway, e->check.token);

	struct sockaddr_ll dst = {
		.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IPV6),
		.sll_ifindex = obs->ifindex, .sll_halen = 6,
	};
	uint8_t p[72] = { [0] = 0x60, [5] = 32, [6] = 58, [7] = 255, [40] = ND_NEIGHBOR_SOLICIT };

	if (odhcpd_get_interface_linklocal_addr(obs->iface, &e->check.source) ||
	    !IN6_IS_ADDR_LINKLOCAL(&e->check.source))
		return false;
	memcpy(dst.sll_addr, e->mac, 6);
	memcpy(p + 8, &e->check.source, 16);
	memcpy(p + 24, &e->addr, 16);
	memcpy(p + 48, &e->addr, 16);
	p[64] = ND_OPT_SOURCE_LINKADDR;
	p[65] = 1;
	memcpy(p + 66, obs->mac, 6);
	uint16_t sum = verify_checksum(p, sizeof(p));
	p[42] = sum >> 8;
	p[43] = sum;
	return sendto(obs->probe.fd, p, sizeof(p), MSG_DONTWAIT, (struct sockaddr *)&dst,
		      sizeof(dst)) == (ssize_t)sizeof(p);
}

static void probe_ready(struct uloop_fd *fd, _o_unused unsigned int events)
{
	struct prime_observer *obs = container_of(fd, struct prime_observer, probe);
	time_t now = odhcpd_time();

	for (int k = 0; k < 32; k++) {
		struct sockaddr_ll from = {};
		socklen_t len = sizeof(from);
		uint8_t p[1500];
		ssize_t n = recvfrom(fd->fd, p, sizeof(p), MSG_DONTWAIT,
				     (struct sockaddr *)&from, &len);

		if (n < 0)
			break;
		if (from.sll_pkttype != PACKET_HOST || from.sll_halen != 6 ||
		    !verify_packet(p, n))
			continue;
		if (prime_upstream_reply(obs, now, from.sll_ifindex, from.sll_addr, p, n))
			continue;
		if (from.sll_ifindex == obs->ifindex && n >= 64 && p[40] == 136 && p[7] == 255) {
			struct in6_addr target;
			memcpy(&target, p + 48, sizeof(target));
			ndp_flight_end(&obs->flights, &target, (uint64_t)now * 1000, false);
		}
		if (obs->automatic && !obs->wan)
			continue;
		if (from.sll_ifindex != obs->ifindex && from.sll_ifindex != obs->wan)
			continue;
		for (unsigned i = 0; i < obs->cache.count; i++) {
			struct prime_entry *e = &obs->cache.entries[i];
			struct verification *v = &e->check;

			if ((v->stage != WAIT_NA && v->stage != WAIT_ECHO) ||
			    now >= v->due || !prime_client_on_path(e, &obs->gateway, now) ||
			    !prime_eligible(&e->addr))
				continue;
			if (v->stage == WAIT_NA && from.sll_ifindex == obs->ifindex &&
			    !memcmp(from.sll_addr, e->mac, 6) &&
			    verify_na(p, n, &e->addr, &v->source, e->mac)) {
				v->stage = SEND_ECHO;
				v->lan_at = now;
				v->due = now;
				obs->lan_replies++;
				prime_renew(e, now);
				if (e->relay.missing)
					e->relay.reply = now;
				relay_schedule(obs->audit);
				break;
			}
			if (v->stage == WAIT_ECHO && from.sll_ifindex == obs->wan &&
			    !memcmp(from.sll_addr, obs->router, 6) &&
			    verify_echo(p, n, &obs->gateway, &e->addr, v->token)) {
				v->stage = VERIFIED;
				v->gateway_at = e->last_verified = now;
				v->due = now + VERIFY_INTERVAL;
				obs->gateway_replies++;
				break;
			}
		}
	}
}

/* One attempt per tick, round robin. No route, proxy or neighbor writes. */
static void verify_tick(struct uloop_timeout *timer)
{
	struct prime_observer *obs = container_of(timer, struct prime_observer, tick);
	struct prime_cache *c = &obs->cache;
	time_t now = odhcpd_time();
	unsigned start = obs->cursor;
	bool sent = false;

	prime_upstream_tick(obs, now);
	if (obs->automatic && !obs->wan) {
		uloop_timeout_set(timer, NDP_TICK_MS);
		return;
	}
	/* Finish a successful LAN check before starting another pair. */
	for (unsigned j = 0; j < c->count; j++) {
		if (c->entries[j].check.stage == SEND_ECHO) {
			start = j;
			break;
		}
	}
	for (unsigned k = 0; k < c->count; k++) {
		unsigned i = (start + k) % c->count;
		struct prime_entry *e = &c->entries[i];
		struct verification *v = &e->check;

		bool in_scope = refresh_scope(e, now);
		if (!in_scope || !prime_client_on_path(e, &obs->gateway, now)) {
			unsigned expired = in_scope ? prime_expired_wait(e, now) : 0;
			if (expired)
				relay_expired_waiting_lan(obs->audit, &e->addr, expired, now);
			verification_reset(v, 0);
			relay_reset(&e->relay);
			continue;
		}
		if (now < v->due)
			continue;
		if (v->stage == WAIT_NA || v->stage == WAIT_ECHO) {
			if (v->stage == WAIT_NA)
				obs->lan_timeouts++;
			else
				obs->gateway_timeouts++;
			v->stage = VERIFY_IDLE;
			v->due = now + VERIFY_RETRY;
			continue;
		}
		if (sent)
			continue;
		bool echo = v->stage == SEND_ECHO && now - v->lan_at < VERIFY_LAN_WINDOW_S;
		if (echo && (!obs->wan || !e->neighbor || !prime_eligible(&obs->gateway))) {
			obs->gateway_skipped++;
			v->stage = VERIFY_IDLE;
			v->due = now + VERIFY_RETRY;
			continue;
		}
		sent = true;
		obs->cursor = i + 1;
		if (!echo)
			verification_reset(v, 0);
		if (!send_check(obs, e, echo)) {
			obs->send_errors++;
			v->stage = VERIFY_IDLE;
			v->due = now + VERIFY_RETRY;
		} else if (echo) {
			obs->gateway_probes++;
			v->stage = WAIT_ECHO;
			v->due = now + VERIFY_ECHO_S;
		} else {
			obs->lan_probes++;
			v->stage = WAIT_NA;
			v->due = now + VERIFY_NA_S;
		}
	}
	uloop_timeout_set(timer, NDP_TICK_MS);
}

int prime_probe_open(struct prime_observer *obs)
{
	static struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 6),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_ICMPV6, 0, 4),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 40),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ND_NEIGHBOR_ADVERT, 1, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ICMP6_ECHO_REPLY, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 1500),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	struct sock_fprog prog = { .len = ARRAY_SIZE(filter), .filter = filter };
	struct sockaddr_ll ll = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IPV6) };
	int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

	if (fd < 0)
		return -1;
	obs->probe.fd = fd;
	obs->probe.cb = probe_ready;
	if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) ||
	    bind(fd, (struct sockaddr *)&ll, sizeof(ll)) ||
	    uloop_fd_add(&obs->probe, ULOOP_READ)) {
		close(fd);
		obs->probe.fd = -1;
		return -1;
	}
	obs->tick.cb = verify_tick;
	uloop_timeout_set(&obs->tick, NDP_TICK_MS);
	return 0;
}

void prime_observe(struct interface *iface, const struct in6_addr *addr,
		   const uint8_t *mac, enum prime_event event)
{
	struct prime_observer *obs = iface->prime;

	if (!obs || (mac && !memcmp(mac, obs->mac, 6)) ||
	    (event != PRIME_LOST && !prime_eligible(addr)))
		return;
	time_t now = odhcpd_time();
	if (event != PRIME_LOST)
		ndp_flight_end(&obs->flights, addr, (uint64_t)now * 1000, false);
	unsigned expired = prime_record(&obs->cache, addr, mac, event, now);
	if (expired)
		relay_expired_waiting_lan(obs->audit, addr, expired, now);
}

static void maintenance(struct uloop_timeout *timer)
{
	struct prime_observer *obs = container_of(timer, struct prime_observer, gc);
	struct prime_cache *cache = &obs->cache;
	struct tpacket_stats stats;
	socklen_t len = sizeof(stats);

	prime_upstream_refresh(obs);
	time_t now = odhcpd_time();

	prime_expire(cache, now);
	for (unsigned int i = 0; i < cache->count;) {
		if (refresh_scope(&cache->entries[i], now)) {
			i++;
			continue;
		}
		cache->entries[i] = cache->entries[--cache->count];
		cache->expired++;
	}
	bool lost = false;
	if (!getsockopt(obs->listener.fd, SOL_PACKET, PACKET_STATISTICS, &stats, &len)) {
		obs->drops += stats.tp_drops;
		lost |= stats.tp_drops != 0;
	}
	if (obs->probe.fd >= 0 &&
	    !getsockopt(obs->probe.fd, SOL_PACKET, PACKET_STATISTICS, &stats, &len)) {
		obs->probe_drops += stats.tp_drops;
		lost |= stats.tp_drops != 0;
	}
	if (lost)
		prime_reset_lan(obs, NDP_RESET_SOCKET);
	uloop_timeout_set(timer, NDP_MAINTENANCE_MS);
}

static void source_ready(struct uloop_fd *fd, _o_unused unsigned int events)
{
	struct prime_observer *obs = container_of(fd, struct prime_observer, listener);

	for (int i = 0; i < 64; i++) {
		struct sockaddr_ll from = {};
		socklen_t len = sizeof(from);
		struct ip6_hdr ip;
		ssize_t n = recvfrom(fd->fd, &ip, sizeof(ip), MSG_DONTWAIT,
				     (struct sockaddr *)&from, &len);

		if (n < 0)
			break;
		if (n == sizeof(ip) && from.sll_halen == 6 && from.sll_pkttype != PACKET_OUTGOING)
			prime_observe(obs->iface, &ip.ip6_src, from.sll_addr, PRIME_SOURCE);
	}
}

/* Match ping6 replies by payload even if the kernel selected a global
 * source. Unrelated Echo replies remain valid evidence of client traffic. */
static int source_open(struct prime_observer *obs)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 8),
		BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xe0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x20, 0, 12),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 6),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_ICMPV6, 0, 9),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 40),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ND_NEIGHBOR_ADVERT, 8, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ICMP6_ECHO_REPLY, 0, 6),
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 8 + sizeof(ndp_probe_cookie), 0, 4),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 48),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ntohl(ndp_probe_cookie[0]), 0, 2),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 52),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ntohl(ndp_probe_cookie[1]), 1, 0),
		BPF_STMT(BPF_RET | BPF_K, sizeof(struct ip6_hdr)),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	struct sock_fprog prog = { .len = ARRAY_SIZE(filter), .filter = filter };
	struct sockaddr_ll ll = {
		.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IPV6),
		.sll_ifindex = obs->ifindex,
	};
	int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);

	if (fd < 0)
		return -1;
	obs->listener.fd = fd;
	obs->listener.cb = source_ready;
	if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) ||
	    bind(fd, (struct sockaddr *)&ll, sizeof(ll)) ||
	    uloop_fd_add(&obs->listener, ULOOP_READ)) {
		close(fd);
		return -1;
	}
	return 0;
}

static void observer_close(struct interface *iface, enum ndp_reset_reason reason)
{
	struct prime_observer *obs = iface->prime;

	prime_reset_lan(obs, reason);
	uloop_timeout_cancel(&obs->refresh);
	prime_scan_cancel(obs->scan);
	if (obs->probe.fd >= 0) {
		uloop_timeout_cancel(&obs->tick);
		uloop_fd_delete(&obs->probe);
		close(obs->probe.fd);
	}
	relay_close(obs->audit);
	uloop_timeout_cancel(&obs->gc);
	uloop_fd_delete(&obs->listener);
	close(obs->listener.fd);
	free(obs);
	iface->prime = NULL;
}

void prime_setup(struct interface *iface, bool enable)
{
	struct prime_observer *obs = iface->prime;
	uint8_t mac[6];
	bool repair = (iface->prime_auto || !IN6_IS_ADDR_UNSPECIFIED(&iface->prime_gateway)) &&
		      iface->ndp_prime_repair && iface->learn_routes;
	enable = enable && iface->ndp_prime && !iface->master && iface->ifindex > 0;
	bool same = enable && obs && obs->ifindex == iface->ifindex && obs->repair == repair &&
		    obs->automatic == iface->prime_auto && obs->bootstrap == iface->prime_bootstrap &&
		    IN6_ARE_ADDR_EQUAL(&iface->prime_gateway, &obs->configured_gateway) &&
		    IN6_ARE_ADDR_EQUAL(&iface->prime_nexthop, &obs->configured_hop);

	if (enable && odhcpd_get_mac(iface, mac)) {
		warn("Cannot read MAC for NDP observer on %s: %m", iface->name);
		if (same) {
			prime_reset_lan(obs, NDP_RESET_INTERFACE);
			return;
		}
		enable = false;
	}
	if (same && !memcmp(mac, obs->mac, 6)) {
		prime_upstream_start(obs);
		return;
	}
	if (obs) {
		bool changed = !enable || obs->ifindex != iface->ifindex || memcmp(mac, obs->mac, 6);
		observer_close(iface, changed ? NDP_RESET_INTERFACE : NDP_RESET_CONFIG);
	}
	if (!enable)
		return;

	obs = calloc(1, sizeof(*obs));
	if (!obs) {
		warn("No memory for NDP observation on %s", iface->name);
		return;
	}
	obs->iface = iface;
	obs->ifindex = iface->ifindex;
	memcpy(obs->mac, mac, 6);
	if (source_open(obs)) {
		warn("NDP observation unavailable on %s: %m", iface->name);
		free(obs);
		return;
	}
	iface->prime = obs;
	obs->probe.fd = -1;
	obs->configured_gateway = iface->prime_gateway;
	obs->configured_hop = iface->prime_nexthop;
	obs->automatic = iface->prime_auto;
	obs->bootstrap = iface->prime_bootstrap;
	obs->repair = repair;
	if (!obs->automatic) {
		obs->gateway = iface->prime_gateway;
		obs->hop = iface->prime_nexthop;
	}
	prime_upstream_start(obs);
	obs->gc.cb = maintenance;
	uloop_timeout_set(&obs->gc, NDP_MAINTENANCE_MS);
}
