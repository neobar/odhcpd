/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include "ndp-wan.h"
#include "ndp-ns.h"

/* One table per downstream observer. The full address includes the /64.
 * A slot records an attempt, never a negative result or proof of resolution. */
#define NDP_FLIGHT_MS 3500U
#define NDP_FLIGHT_MAX 512U

struct ndp_flight {
	struct in6_addr target;
	int master;
	uint64_t until, joined;
};

struct ndp_flights {
	struct ndp_flight slots[NDP_FLIGHT_MAX];
	uint64_t started, merged, evidence, expired, full, uncertain, retries;
	unsigned high_watermark;
};

typedef int (*ndp_state_query)(int index, const struct in6_addr *target);

bool ndp_flight_candidate(const struct ndp_ns *ns, bool wan, bool tx);
bool ndp_flight_join(struct ndp_flights *f, int lan, int master, const struct in6_addr *target,
		     uint64_t now, ndp_state_query incomplete);
unsigned ndp_flight_active(const struct ndp_flights *f, uint64_t now);
void ndp_flight_start(struct ndp_flights *f, int master, const struct in6_addr *target, uint64_t now);
int ndp_flight_end(struct ndp_flights *f, const struct in6_addr *target, uint64_t now, bool failed);
/* Reset totals belong to the logical LAN, surviving observer replacement. */
enum ndp_reset_reason {
	NDP_RESET_PREFIX, NDP_RESET_INTERFACE, NDP_RESET_SOCKET, NDP_RESET_NETLINK,
	NDP_RESET_CONFIG, NDP_RESET_COUNT
};

struct ndp_reset_stats {
	uint64_t by_reason[NDP_RESET_COUNT], entries;
};

struct interface;
typedef bool (*ndp_keep_target)(const struct interface *, const struct in6_addr *);
uint64_t ndp_flight_ms(void);
void ndp_flight_reset(struct ndp_flights *f, struct ndp_reset_stats *stats,
		      enum ndp_reset_reason reason, uint64_t now, int master,
		      ndp_keep_target keep, const struct interface *iface);
