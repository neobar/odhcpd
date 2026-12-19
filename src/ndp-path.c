/* SPDX-License-Identifier: GPL-2.0-only */
#include <syslog.h>
#include "ndp-path.h"

static const struct prime_policy policies[] = {
	[PR_NONE] = { "none", PRIME_UNKNOWN, 0, LOG_DEBUG },
	[PR_VERIFIED] = { "verified", PRIME_OK, 0, LOG_DEBUG },
	[PR_DISCOVERING] = { "discovering", PRIME_UNKNOWN, 0, LOG_DEBUG },
	[PR_CHECKING_ROUTER] = { "checking_router", PRIME_UNKNOWN, 0, LOG_DEBUG },
	[PR_CHECKING_GATEWAY] = { "checking_gateway", PRIME_UNKNOWN, 0, LOG_DEBUG },
	[PR_ROUTE_UPDATE] = { "route_update", PRIME_UNKNOWN, 350, LOG_DEBUG },
	[PR_SCAN_TIMEOUT] = { "scan_timeout", PRIME_UNKNOWN, 2000, LOG_WARNING },
	[PR_SCAN_RECEIVE_FAILED] = { "scan_receive_failed", PRIME_UNKNOWN, 2000, LOG_WARNING },
	[PR_SCAN_INTERRUPTED] = { "scan_interrupted", PRIME_UNKNOWN, 2000, LOG_WARNING },
	[PR_SCAN_ERROR] = { "scan_error", PRIME_UNKNOWN, 2000, LOG_WARNING },
	[PR_SCAN_UNAVAILABLE] = { "scan_unavailable", PRIME_UNKNOWN, 2000, LOG_WARNING },
	[PR_NEIGHBOR_REQUEST_FAILED] = { "neighbor_request_failed", PRIME_UNKNOWN, 2000, LOG_WARNING },
	[PR_INVALID_SNAPSHOT] = { "invalid_snapshot", PRIME_UNKNOWN, 2000, LOG_WARNING },
	[PR_MULTIPATH] = { "multipath", PRIME_UNKNOWN, 0, LOG_WARNING },
	[PR_SOURCE_SPECIFIC_ROUTE] = { "source_specific_route", PRIME_UNKNOWN, 0, LOG_WARNING },
	[PR_ROUTER_CAPACITY] = { "router_capacity", PRIME_UNKNOWN, 0, LOG_WARNING },
	[PR_NO_GLOBAL_ROUTER_NEIGHBOR] = { "no_global_router_neighbor", PRIME_UNKNOWN, 0, LOG_WARNING },
	[PR_BOOTSTRAP_DISABLED] = { "bootstrap_disabled", PRIME_UNKNOWN, 0, LOG_WARNING },
	[PR_PROBE_UNAVAILABLE] = { "probe_unavailable", PRIME_UNKNOWN, 0, LOG_WARNING },
	[PR_AMBIGUOUS_DEFAULT] = { "ambiguous_default", PRIME_INVALID, 0, LOG_WARNING },
	[PR_NO_MATCHING_DEFAULT] = { "no_matching_default", PRIME_INVALID, 0, LOG_WARNING },
	[PR_NO_ROUTER_NEIGHBOR] = { "no_router_neighbor", PRIME_INVALID, 0, LOG_WARNING },
	[PR_AMBIGUOUS_GATEWAY] = { "ambiguous_gateway", PRIME_INVALID, 0, LOG_WARNING },
	[PR_AMBIGUOUS_PREFIX] = { "ambiguous_prefix", PRIME_INVALID, 0, LOG_WARNING },
	[PR_NO_MASTER_PREFIX] = { "no_master_prefix", PRIME_INVALID, 0, LOG_WARNING },
	[PR_PATH_CHANGED] = { "path_changed", PRIME_INVALID, 0, LOG_WARNING },
	[PR_PREFIX_CHANGED] = { "prefix_changed", PRIME_INVALID, 0, LOG_WARNING },
	[PR_ROUTE_CHANGED] = { "route_changed", PRIME_INVALID, 0, LOG_WARNING },
	[PR_NEXT_HOP_CHANGED] = { "next_hop_changed", PRIME_INVALID, 0, LOG_WARNING },
	[PR_ROUTER_NS_FAILED] = { "router_ns_failed", PRIME_UNKNOWN, 0, LOG_WARNING },
	[PR_ECHO_SEND_FAILED] = { "echo_send_failed", PRIME_UNKNOWN, 0, LOG_WARNING },
	[PR_ROUTER_NA_TIMEOUT] = { "router_na_timeout", PRIME_UNKNOWN, 0, LOG_WARNING },
	[PR_ECHO_TIMEOUT] = { "echo_timeout", PRIME_UNKNOWN, 0, LOG_WARNING },
	[PR_GATEWAY_UNREACHABLE] = { "gateway_unreachable", PRIME_INVALID, 0, LOG_WARNING },
	[PR_INVALID_SCAN_RESULT] = { "invalid_scan_result", PRIME_INVALID, 0, LOG_ERR },
};
_Static_assert(sizeof(policies) / sizeof(*policies) == PR_COUNT, "path policy");

const struct prime_policy *prime_policy(enum prime_reason reason)
{
	if ((unsigned)reason >= PR_COUNT || !policies[reason].name)
		return &policies[PR_INVALID_SCAN_RESULT];
	return &policies[reason];
}

/* Bound fast retries without converting repeated unknowns into evidence
 * against the path. Maintenance continues to scan after the fast retries. */
unsigned prime_scan_retry_ms(enum prime_reason reason, unsigned *streak)
{
	const struct prime_policy *policy = prime_policy(reason);

	if (reason == PR_NONE || policy->state != PRIME_UNKNOWN) {
		*streak = 0;
		return 0;
	}
	return ++*streak <= 2 ? policy->retry_ms : 0;
}

const char *prime_state_name(enum prime_state state)
{
	switch (state) {
	case PRIME_OK: return "ok";
	case PRIME_UNKNOWN: return "unknown";
	case PRIME_INVALID: return "invalid";
	}
	return "invalid";
}

void prime_default(struct prime_routes *r, const struct in6_addr *hop,
				 unsigned prefix, uint32_t metric)
{
	if (!r->found || prefix > r->prefix || (prefix == r->prefix && metric < r->metric)) {
		*r = (struct prime_routes){ .hop = *hop, .prefix = prefix, .metric = metric,
					   .found = true };
	} else if (prefix == r->prefix && metric == r->metric &&
		   !IN6_ARE_ADDR_EQUAL(hop, &r->hop)) {
		r->ambiguous = true;
	}
}

enum prime_reason prime_select_gateway(struct prime_path *path,
					      const struct prime_router *routers, unsigned count)
{
	struct in6_addr match = {};

	if (!IN6_IS_ADDR_UNSPECIFIED(&path->gateway))
		return PR_NONE;
	for (unsigned i = 0; i < count; i++) {
		if (memcmp(routers[i].mac, path->mac, 6) ||
		    memcmp(&routers[i].addr, &path->source, 8) ||
		    IN6_ARE_ADDR_EQUAL(&routers[i].addr, &path->source))
			continue;
		if (!IN6_IS_ADDR_UNSPECIFIED(&match) && !IN6_ARE_ADDR_EQUAL(&match, &routers[i].addr))
			return PR_AMBIGUOUS_GATEWAY;
		match = routers[i].addr;
	}
	if (IN6_IS_ADDR_UNSPECIFIED(&match))
		return PR_NONE;
	path->origin = PATH_NEIGHBOR;
	path->gateway = match;
	return PR_NONE;
}

bool prime_same_router(const struct prime_path *next, const struct prime_path *last)
{
	return last->index > 0 && last->index == next->index &&
	       !memcmp(&last->gateway, &next->source, 8) &&
	       IN6_ARE_ADDR_EQUAL(&last->hop, &next->hop) && !memcmp(last->mac, next->mac, 6);
}

enum prime_reason prime_fallback(struct prime_path *p, const struct prime_path *last,
					      bool bootstrap)
{
	if (prime_same_router(p, last)) {
		p->gateway = last->gateway;
		p->origin = PATH_CACHED;
	} else {
		if (!bootstrap)
			return PR_BOOTSTRAP_DISABLED;
		/* A hypothesis for a unicast Neighbor Solicitation only. */
		p->gateway = p->source;
		memset(p->gateway.s6_addr + 8, 0, 8);
		p->gateway.s6_addr[15] = 1;
		p->origin = PATH_PROBE;
	}
	return IN6_ARE_ADDR_EQUAL(&p->gateway, &p->source) ? PR_NO_GLOBAL_ROUTER_NEIGHBOR : PR_NONE;
}

bool prime_recheck(enum prime_origin origin, enum prime_origin previous,
				 time_t age, unsigned interval)
{
	return origin == PATH_CACHED && (previous != PATH_CACHED || age >= interval);
}
