/* SPDX-License-Identifier: GPL-2.0-only */
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <netinet/icmp6.h>
#include "ndp-internal.h"

/* Resolve only the configured next hop on the relay master for this /64.
 * Never retain a pointer to another interface across a config reload. */
static bool master_matches(int index, const struct in6_addr *gateway)
{
	struct interface *iface;

	avl_for_each_element(&interfaces, iface, avl) {
		if (!iface->master || iface->ndp != MODE_RELAY || iface->ifindex != index)
			continue;
		for (size_t i = 0; i < iface->addr6_len; i++)
			if (iface->addr6[i].prefix_len == 64 &&
			    !memcmp(&iface->addr6[i].addr.in6, gateway, 8))
				return true;
	}
	return false;
}

static void reset_router(struct prime_observer *obs)
{
	obs->wan = 0;
	obs->scan_streak = 0;
	relay_wan(obs->audit, 0);
	for (unsigned i = 0; i < obs->cache.count; i++)
		verification_reset(&obs->cache.entries[i].check, 0);
}

/* A failed read pauses writes. Only evidence of an invalid path resets
 * client verification. Keep the policy and diagnostics in one place. */
static void prime_set_state(struct prime_observer *obs, enum prime_reason reason)
{
	const struct prime_policy *policy = prime_policy(reason);
	enum prime_reason previous = obs->reason;

	if (policy->state == PRIME_INVALID) {
		obs->failures = 0;
		if (obs->wan)
			reset_router(obs);
	}
	relay_hold(obs->audit, policy->state != PRIME_OK);
	obs->reason = reason;
	if (previous == reason)
		return;
	if (policy->level <= LOG_WARNING)
		__iflog(policy->level, "NDP gateway on %s (%s, %s)", obs->iface->name,
			prime_state_name(policy->state), prime_reason_name(reason));
	else if (reason == PR_VERIFIED && prime_policy(previous)->level <= LOG_WARNING)
		notice("NDP gateway verification restored on %s", obs->iface->name);
}

static void challenge_failed(struct prime_observer *obs, enum prime_reason reason)
{
	obs->challenge_until = 0;
	if (obs->candidate.origin == PATH_PROBE)
		obs->bootstrap_failures++;
	if (obs->wan && ++obs->failures >= PRIME_CHALLENGE_LIMIT)
		reason = PR_GATEWAY_UNREACHABLE;
	prime_set_state(obs, reason);
}

static void invalidate_path(struct prime_observer *obs, enum prime_reason reason)
{
	prime_scan_cancel(obs->scan);
	obs->scan = NULL;
	obs->challenge_until = 0;
	prime_set_state(obs, reason);
	unsigned retry = prime_policy(reason)->retry_ms;
	uloop_timeout_set(&obs->refresh, retry ? retry : NDP_SETTLE_MS);
}

void prime_default_changed(const struct nlmsghdr *h)
{
	struct interface *iface;

	avl_for_each_element(&interfaces, iface, avl) {
		struct prime_observer *obs = iface->prime;

		if (!obs || !obs->automatic)
			continue;
		const struct prime_path *path = obs->scan ? prime_scan_path(obs->scan) : &obs->candidate;
		if (!path->index)
			continue;
		enum prime_reason reason = prime_route_row(path, h, NULL);
		if (reason != PR_NONE)
			invalidate_path(obs, reason == PR_ROUTE_CHANGED ? reason : PR_ROUTE_UPDATE);
	}
}

void prime_router(int index, const struct in6_addr *addr, const uint8_t *mac, bool usable)
{
	struct interface *iface;

	avl_for_each_element(&interfaces, iface, avl) {
		struct prime_observer *obs = iface->prime;

		if (obs && obs->automatic) {
			if (index == obs->candidate.index &&
			    IN6_ARE_ADDR_EQUAL(addr, &obs->candidate.hop) &&
			    (!usable || memcmp(mac, obs->candidate.mac, 6)))
				invalidate_path(obs, PR_NEXT_HOP_CHANGED);
			continue;
		}
		if (!obs || obs->probe.fd < 0 || !IN6_ARE_ADDR_EQUAL(addr, &obs->hop))
			continue;
		if (!usable || (mac[0] & 1) || !memcmp(mac, (uint8_t[6]){}, 6)) {
			if (obs->wan == index)
				reset_router(obs);
			continue;
		}
		if (!master_matches(index, &obs->gateway))
			continue;
		if (obs->wan && (obs->wan != index || memcmp(mac, obs->router, 6)))
			reset_router(obs);
		obs->wan = index;
		relay_wan(obs->audit, index);
		memcpy(obs->router, mac, 6);
	}
}

bool prime_repair_context(int lan, int wan, const struct in6_addr *gateway,
			  const struct in6_addr *addr)
{
	struct interface *iface;

	if (lan <= 0 || wan <= 0 || lan == wan || !master_matches(wan, gateway) ||
	    !prime_eligible(addr) || !prime_eligible(gateway))
		return false;
	avl_for_each_element(&interfaces, iface, avl) {
		if (iface->ifindex == lan && iface->prime && iface->prime->wan == wan &&
		    prime_path_allows_repair(iface->prime) &&
		    iface->ndp == MODE_RELAY && !iface->master && iface->learn_routes &&
		    iface->ndp_prime && iface->ndp_prime_repair &&
		    IN6_ARE_ADDR_EQUAL(&iface->prime->gateway, gateway))
			return true;
	}
	return false;
}

/* Ask only the default router, never multicast a speculative target.
 * The source link-layer option is optional for a unicast NS. */
static bool ask_router(struct prime_observer *obs, const struct prime_path *path)
{
	struct sockaddr_ll dst = {
		.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IPV6),
		.sll_ifindex = path->index, .sll_halen = 6,
	};
	uint8_t p[64] = { [0] = 0x60, [5] = 24, [6] = 58, [7] = 255, [40] = ND_NEIGHBOR_SOLICIT };

	memcpy(dst.sll_addr, path->mac, 6);
	memcpy(p + 8, &path->source, 16);
	memcpy(p + 24, &path->gateway, 16);
	memcpy(p + 48, &path->gateway, 16);
	uint16_t sum = verify_checksum(p, sizeof(p));
	p[42] = sum >> 8;
	p[43] = sum;
	return sendto(obs->probe.fd, p, sizeof(p), MSG_DONTWAIT, (struct sockaddr *)&dst,
		      sizeof(dst)) == (ssize_t)sizeof(p);
}

static void challenge(struct prime_observer *obs, bool ns)
{
	const struct prime_path *p = &obs->candidate;

	obs->waiting_na = ns;
	if (ns && p->origin == PATH_PROBE)
		obs->bootstrap_probes++;
	if (!(ns ? ask_router(obs, p) :
	      prime_send_echo(obs, p->index, p->mac, &p->source, &p->gateway, obs->challenge))) {
		obs->send_errors++;
		challenge_failed(obs, ns ? PR_ROUTER_NS_FAILED : PR_ECHO_SEND_FAILED);
		return;
	}
	obs->challenge_until = odhcpd_time() + PRIME_CHALLENGE_S;
	/* Keep the outage reason visible across retries, until the result changes. */
	if (obs->reason == PR_NONE || obs->reason == PR_DISCOVERING ||
	    obs->reason == PR_VERIFIED || obs->reason == PR_ROUTE_UPDATE ||
	    obs->reason == PR_CHECKING_ROUTER || obs->reason == PR_CHECKING_GATEWAY)
		prime_set_state(obs, ns ? PR_CHECKING_ROUTER : PR_CHECKING_GATEWAY);
}

static void start_verification(struct prime_observer *obs);

static void accept_path(struct prime_observer *obs)
{
	const struct prime_path *path = &obs->candidate;

	obs->challenge_until = 0;
	if (!master_matches(path->index, &path->gateway) || !prime_eligible(&path->gateway))
		return invalidate_path(obs, PR_PREFIX_CHANGED);
	if (!IN6_ARE_ADDR_EQUAL(&obs->gateway, &path->gateway)) {
		relay_close(obs->audit);
		obs->audit = NULL;
	}
	obs->failures = 0;
	obs->checked_at = odhcpd_time();
	obs->verified_path = *path;
	obs->gateway = path->gateway;
	obs->hop = path->hop;
	obs->wan = path->index;
	memcpy(obs->router, path->mac, 6);
	prime_set_state(obs, PR_VERIFIED);
	start_verification(obs);
	relay_wan(obs->audit, obs->wan);
}

/* Socket reuse during reload need not generate a neighbor event. */
static void query_router(struct prime_observer *obs)
{
	struct interface *iface;

	if (obs->automatic || obs->probe.fd < 0 || obs->wan)
		return;
	avl_for_each_element(&interfaces, iface, avl) {
		if (iface->master && iface->ndp == MODE_RELAY &&
		    master_matches(iface->ifindex, &obs->gateway))
			netlink_query_router(iface->ifindex, &obs->hop);
	}
}

static void scan_finished(void *arg, const struct prime_path *path, enum prime_reason reason)
{
	struct prime_observer *obs = arg;

	obs->scan = NULL;
	if ((reason == PR_NONE) != (path != NULL) || reason == PR_VERIFIED)
		reason = PR_INVALID_SCAN_RESULT;
	unsigned retry = prime_scan_retry_ms(reason, &obs->scan_streak);
	if (reason != PR_NONE) {
		if (obs->scan_streak)
			obs->scan_errors++;
		if (retry)
			uloop_timeout_set(&obs->refresh, retry);
		return prime_set_state(obs, reason);
	}

	/* Evaluate the link before applying any optional gateway policy. */
	struct prime_path next = *path;
	if (obs->wan && !prime_same_router(&next, &obs->verified_path))
		prime_set_state(obs, PR_PATH_CHANGED);
	if (IN6_IS_ADDR_UNSPECIFIED(&next.gateway)) {
		reason = prime_fallback(&next, &obs->verified_path, obs->bootstrap);
		if (reason != PR_NONE)
			return prime_set_state(obs, reason);
	}
	if (!prime_eligible(&next.gateway) || !master_matches(next.index, &next.gateway))
		return prime_set_state(obs, PR_PREFIX_CHANGED);

	bool same = obs->wan && IN6_ARE_ADDR_EQUAL(&obs->gateway, &next.gateway);
	if (same && !prime_recheck(next.origin, obs->verified_path.origin,
				   odhcpd_time() - obs->checked_at, VERIFY_INTERVAL)) {
		obs->verified_path.origin = next.origin;
		prime_set_state(obs, PR_VERIFIED);
		obs->failures = 0;
		start_verification(obs);
		return;
	}
	if (!same && obs->wan)
		prime_set_state(obs, PR_PATH_CHANGED);
	obs->candidate = next;
	if (obs->probe.fd < 0 && prime_probe_open(obs))
		return prime_set_state(obs, PR_PROBE_UNAVAILABLE);
	challenge(obs, next.origin == PATH_PROBE || (next.origin == PATH_CACHED && !same));
}

static void refresh_path(struct uloop_timeout *timer)
{
	struct prime_observer *obs = container_of(timer, struct prime_observer, refresh);
	struct prime_path input = { .gateway = obs->configured_gateway, .hop = obs->configured_hop };
	struct interface *iface;

	if (obs->scan || obs->challenge_until)
		return;
	avl_for_each_element(&interfaces, iface, avl) {
		if (!iface->master || iface->ndp != MODE_RELAY || iface->ifindex <= 0)
			continue;
		for (size_t i = 0; i < iface->addr6_len; i++) {
			const struct odhcpd_ipaddr *ip = &iface->addr6[i];
			const struct in6_addr *addr = &ip->addr.in6;

			if (ip->prefix_len != 64 || ip->tentative || (addr->s6_addr[0] & 0xe0) != 0x20 ||
			    ip->preferred_lt <= (uint32_t)odhcpd_time() ||
			    (!IN6_IS_ADDR_UNSPECIFIED(&input.gateway) && memcmp(addr, &input.gateway, 8)))
				continue;
			if (input.index && (input.index != iface->ifindex || memcmp(&input.source, addr, 8)))
				return scan_finished(obs, NULL, PR_AMBIGUOUS_PREFIX);
			input.index = iface->ifindex;
			input.source = *addr;
		}
	}
	if (!input.index)
		return scan_finished(obs, NULL, PR_NO_MASTER_PREFIX);
	obs->scan = prime_scan_start(&input, scan_finished, obs);
	if (!obs->scan)
		scan_finished(obs, NULL, PR_SCAN_UNAVAILABLE);
	else if (!prime_scan_strict(obs->scan))
		obs->unfiltered++;
}

/* Retry only the missing resource. A late audit needs the next hop
 * already learned while verification was running. */
static void start_verification(struct prime_observer *obs)
{
	if (IN6_IS_ADDR_UNSPECIFIED(&obs->gateway) || obs->audit)
		return;
	if (obs->probe.fd < 0 && prime_probe_open(obs)) {
		warn("NDP verification unavailable on %s: %m", obs->iface->name);
		return;
	}
	obs->audit = relay_open(&obs->cache, obs->ifindex, &obs->gateway, obs->repair);
	if (!obs->audit)
		warn("NDP integrity monitoring unavailable on %s: %m", obs->iface->name);
	else if (obs->wan)
		relay_wan(obs->audit, obs->wan);
	query_router(obs);
}

void prime_upstream_tick(struct prime_observer *obs, time_t now)
{
	if (obs->wan && !master_matches(obs->wan, &obs->gateway)) {
		if (obs->automatic)
			invalidate_path(obs, PR_PREFIX_CHANGED);
		else
			reset_router(obs);
	}
	if (obs->challenge_until && now >= obs->challenge_until)
		challenge_failed(obs, obs->waiting_na ? PR_ROUTER_NA_TIMEOUT : PR_ECHO_TIMEOUT);
}

bool prime_upstream_reply(struct prime_observer *obs, time_t now, int index,
			  const uint8_t *mac, const uint8_t *p, size_t len)
{
	const struct prime_path *path = &obs->candidate;

	if (now >= obs->challenge_until || index != path->index || memcmp(mac, path->mac, 6))
		return false;
	if (obs->waiting_na) {
		if (!verify_router_na(p, len, &path->gateway, &path->source, path->mac))
			return false;
		challenge(obs, false);
	} else {
		if (!verify_echo(p, len, &path->gateway, &path->source, obs->challenge))
			return false;
		accept_path(obs);
	}
	return true;
}

void prime_upstream_start(struct prime_observer *obs)
{
	if (!obs->automatic) {
		start_verification(obs);
		return;
	}
	if (!obs->refresh.cb) {
		prime_set_state(obs, PR_DISCOVERING);
		obs->refresh.cb = refresh_path;
	}
	uloop_timeout_set(&obs->refresh, NDP_SETTLE_MS);
}

void prime_upstream_refresh(struct prime_observer *obs)
{
	if (!obs->automatic)
		query_router(obs);
	else if (!obs->refresh.pending)
		refresh_path(&obs->refresh);
}
