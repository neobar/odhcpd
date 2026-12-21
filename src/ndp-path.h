/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include "ndp-limits.h"
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include <string.h>

enum prime_state { PRIME_OK, PRIME_UNKNOWN, PRIME_INVALID };

enum prime_reason {
	PR_NONE,
	PR_VERIFIED,
	PR_DISCOVERING,
	PR_CHECKING_ROUTER,
	PR_CHECKING_GATEWAY,
	PR_ROUTE_UPDATE,
	PR_SCAN_TIMEOUT,
	PR_SCAN_RECEIVE_FAILED,
	PR_SCAN_INTERRUPTED,
	PR_SCAN_ERROR,
	PR_SCAN_UNAVAILABLE,
	PR_NEIGHBOR_REQUEST_FAILED,
	PR_INVALID_SNAPSHOT,
	PR_MULTIPATH,
	PR_SOURCE_SPECIFIC_ROUTE,
	PR_ROUTER_CAPACITY,
	PR_NO_GLOBAL_ROUTER_NEIGHBOR,
	PR_BOOTSTRAP_DISABLED,
	PR_PROBE_UNAVAILABLE,
	PR_AMBIGUOUS_DEFAULT,
	PR_NO_MATCHING_DEFAULT,
	PR_NO_ROUTER_NEIGHBOR,
	PR_AMBIGUOUS_GATEWAY,
	PR_AMBIGUOUS_PREFIX,
	PR_NO_MASTER_PREFIX,
	PR_PATH_CHANGED,
	PR_PREFIX_CHANGED,
	PR_ROUTE_CHANGED,
	PR_NEXT_HOP_CHANGED,
	PR_ROUTER_NS_FAILED,
	PR_ECHO_SEND_FAILED,
	PR_ROUTER_NA_TIMEOUT,
	PR_ECHO_TIMEOUT,
	PR_GATEWAY_UNREACHABLE,
	PR_INVALID_SCAN_RESULT,
	PR_COUNT
};

struct prime_policy {
	const char *action;
	bool fault;
	enum prime_state state;
	unsigned retry_ms; /* Zero uses the normal maintenance interval. */
	int level;
};

const char *prime_reason_name(enum prime_reason reason);
const struct prime_policy *prime_policy(enum prime_reason reason);
unsigned prime_scan_retry_ms(enum prime_reason reason, unsigned *streak);
const char *prime_state_name(enum prime_state state);

enum prime_origin { PATH_FIXED, PATH_NEIGHBOR, PATH_CACHED, PATH_PROBE };

struct prime_path {
	enum prime_origin origin;
	int index;
	struct in6_addr source, hop, gateway;
	uint8_t mac[6];
};

struct prime_routes {
	struct in6_addr hop;
	uint32_t metric;
	unsigned prefix;
	bool found, ambiguous;
};

/* Compare only main-table defaults on the selected master. Source-specific
 * routes take priority over the generic default for this prefix. */
void prime_default(struct prime_routes *r, const struct in6_addr *hop,
				 unsigned prefix, uint32_t metric);

/* A fixed global address can be verified without a populated global
 * neighbor cache. An empty gateway permits active discovery only after
 * the default route and its link-local router have both been resolved. */
struct prime_router {
	struct in6_addr addr;
	uint8_t mac[6];
};

enum prime_reason prime_select_gateway(struct prime_path *path,
					      const struct prime_router *routers, unsigned count);

bool prime_same_router(const struct prime_path *next, const struct prime_path *last);

/* A missing global neighbor is not a missing default route. Reuse only
 * a previously authenticated binding on this exact link and prefix. */
enum prime_reason prime_fallback(struct prime_path *p, const struct prime_path *last,
					      bool bootstrap);

bool prime_recheck(enum prime_origin origin, enum prime_origin previous,
				 time_t age, unsigned interval);
