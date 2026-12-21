/* SPDX-License-Identifier: GPL-2.0-only */
#include <syslog.h>
#include "ndp-path.h"

/* Reasons identify a diagnostic. Only these policies control transitions,
 * retry scheduling and log severity. */
enum path_action {
	PATH_PENDING, PATH_VERIFIED, PATH_SETTLING, PATH_RETRY,
	PATH_UNAVAILABLE, PATH_INVALID, PATH_BUG
};

static const struct prime_policy policies[] = {
	[PATH_PENDING] = { "pending", false, PRIME_UNKNOWN, 0, LOG_DEBUG },
	[PATH_VERIFIED] = { "verified", false, PRIME_OK, 0, LOG_DEBUG },
	[PATH_SETTLING] = { "settling", false, PRIME_UNKNOWN, NDP_SETTLE_MS, LOG_DEBUG },
	[PATH_RETRY] = { "retry", true, PRIME_UNKNOWN, NDP_RETRY_MS, LOG_WARNING },
	[PATH_UNAVAILABLE] = { "unavailable", true, PRIME_UNKNOWN, 0, LOG_WARNING },
	[PATH_INVALID] = { "invalidate", true, PRIME_INVALID, 0, LOG_WARNING },
	[PATH_BUG] = { "internal_error", true, PRIME_INVALID, 0, LOG_ERR },
};

static const struct {
	const char *name;
	enum path_action action;
} diagnostics[] = {
	[PR_NONE] = { "none", PATH_PENDING },
	[PR_VERIFIED] = { "verified", PATH_VERIFIED },
	[PR_DISCOVERING] = { "discovering", PATH_PENDING },
	[PR_CHECKING_ROUTER] = { "checking_router", PATH_PENDING },
	[PR_CHECKING_GATEWAY] = { "checking_gateway", PATH_PENDING },
	[PR_ROUTE_UPDATE] = { "route_update", PATH_SETTLING },
	[PR_SCAN_TIMEOUT] = { "scan_timeout", PATH_RETRY },
	[PR_SCAN_RECEIVE_FAILED] = { "scan_receive_failed", PATH_RETRY },
	[PR_SCAN_INTERRUPTED] = { "scan_interrupted", PATH_RETRY },
	[PR_SCAN_ERROR] = { "scan_error", PATH_RETRY },
	[PR_SCAN_UNAVAILABLE] = { "scan_unavailable", PATH_RETRY },
	[PR_NEIGHBOR_REQUEST_FAILED] = { "neighbor_request_failed", PATH_RETRY },
	[PR_INVALID_SNAPSHOT] = { "invalid_snapshot", PATH_RETRY },
	[PR_MULTIPATH] = { "multipath", PATH_UNAVAILABLE },
	[PR_SOURCE_SPECIFIC_ROUTE] = { "source_specific_route", PATH_UNAVAILABLE },
	[PR_ROUTER_CAPACITY] = { "router_capacity", PATH_UNAVAILABLE },
	[PR_NO_GLOBAL_ROUTER_NEIGHBOR] = { "no_global_router_neighbor", PATH_UNAVAILABLE },
	[PR_BOOTSTRAP_DISABLED] = { "bootstrap_disabled", PATH_UNAVAILABLE },
	[PR_PROBE_UNAVAILABLE] = { "probe_unavailable", PATH_UNAVAILABLE },
	[PR_AMBIGUOUS_DEFAULT] = { "ambiguous_default", PATH_INVALID },
	[PR_NO_MATCHING_DEFAULT] = { "no_matching_default", PATH_INVALID },
	[PR_NO_ROUTER_NEIGHBOR] = { "no_router_neighbor", PATH_INVALID },
	[PR_AMBIGUOUS_GATEWAY] = { "ambiguous_gateway", PATH_INVALID },
	[PR_AMBIGUOUS_PREFIX] = { "ambiguous_prefix", PATH_INVALID },
	[PR_NO_MASTER_PREFIX] = { "no_master_prefix", PATH_INVALID },
	[PR_PATH_CHANGED] = { "path_changed", PATH_INVALID },
	[PR_PREFIX_CHANGED] = { "prefix_changed", PATH_INVALID },
	[PR_ROUTE_CHANGED] = { "route_changed", PATH_INVALID },
	[PR_NEXT_HOP_CHANGED] = { "next_hop_changed", PATH_INVALID },
	[PR_ROUTER_NS_FAILED] = { "router_ns_failed", PATH_UNAVAILABLE },
	[PR_ECHO_SEND_FAILED] = { "echo_send_failed", PATH_UNAVAILABLE },
	[PR_ROUTER_NA_TIMEOUT] = { "router_na_timeout", PATH_UNAVAILABLE },
	[PR_ECHO_TIMEOUT] = { "echo_timeout", PATH_UNAVAILABLE },
	[PR_GATEWAY_UNREACHABLE] = { "gateway_unreachable", PATH_INVALID },
	[PR_INVALID_SCAN_RESULT] = { "invalid_scan_result", PATH_BUG },
};
_Static_assert(sizeof(diagnostics) / sizeof(*diagnostics) == PR_COUNT, "path diagnostics");

static enum prime_reason checked_reason(enum prime_reason reason)
{
	return (unsigned)reason < PR_COUNT && diagnostics[reason].name ? reason : PR_INVALID_SCAN_RESULT;
}

const char *prime_reason_name(enum prime_reason reason)
{
	return diagnostics[checked_reason(reason)].name;
}

const struct prime_policy *prime_policy(enum prime_reason reason)
{
	return &policies[diagnostics[checked_reason(reason)].action];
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
	return ++*streak <= NDP_FAST_RETRIES ? policy->retry_ms : 0;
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
