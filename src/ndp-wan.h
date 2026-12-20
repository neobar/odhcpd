/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* Per relay master. Separate budgets protect local discovery from WAN floods.
 * Capacity covers a full burst plus all refills during one cooldown. */
#define WAN_IN_RATE 128U
#define WAN_IN_BURST 256U
#define WAN_IN_MS 750U
#define WAN_OUT_RATE 8U
#define WAN_OUT_BURST 16U
#define WAN_OUT_MS 3000U
#define WAN_SLOTS(rate, burst, ms) ((burst) + ((rate) * (ms) + 999) / 1000)

struct wan_target {
	struct in6_addr addr;
	uint64_t until;
};

struct wan_budget {
	uint64_t last_ms;
	unsigned credit, next;
	uint64_t admitted, duplicate, limited, probes, errors;
};

struct wan_ns {
	uint8_t master_mac[6];
	bool mac_valid;
	struct wan_budget in, out;
	struct wan_target incoming[WAN_SLOTS(WAN_IN_RATE, WAN_IN_BURST, WAN_IN_MS)];
	struct wan_target outgoing[WAN_SLOTS(WAN_OUT_RATE, WAN_OUT_BURST, WAN_OUT_MS)];
	uint64_t rx, tx, invalid, ignored, socket_drops;
	uint64_t dad, multicast, unicast_ll, unicast_global;
	uint64_t global_rejected, global_no_proxy, global_lookup_errors;
	uint64_t global_na_sent, global_na_errors;
	uint64_t tx_multicast, tx_unicast, tx_filtered;
};

#define DAD_RATE 16U
#define DAD_BURST 32U
#define DAD_MS 750U

#define LAN_NS_RATE 32U
#define LAN_NS_BURST 64U
#define LAN_NS_MS 750U

struct lan_limit {
	struct wan_budget budget;
	struct wan_target targets[WAN_SLOTS(LAN_NS_RATE, LAN_NS_BURST, LAN_NS_MS)];
	uint64_t invalid;
};

struct dad_limit {
	struct wan_budget budget;
	struct wan_target targets[WAN_SLOTS(DAD_RATE, DAD_BURST, DAD_MS)];
};

static inline bool ns_admit(struct wan_budget *b, struct wan_target *ring, unsigned slots,
			    unsigned rate, unsigned burst, unsigned ms,
			    const struct in6_addr *addr, uint64_t now)
{
	unsigned cap = burst * 1000;

	/* All entries in each ring have the same lifetime. */
	for (unsigned i = b->next, n = 0; n < slots; n++) {
		i = i ? i - 1 : slots - 1;
		if (ring[i].until <= now)
			break;
		if (IN6_ARE_ADDR_EQUAL(&ring[i].addr, addr)) {
			b->duplicate++;
			return false;
		}
	}

	/* Credit is in thousandths of a packet. Rejections never renew a target. */
	uint64_t elapsed = now - b->last_ms;
	b->last_ms = now;
	if (!b->admitted || elapsed >= (cap - b->credit + rate - 1) / rate)
		b->credit = cap;
	else
		b->credit += elapsed * rate;
	if (b->credit < 1000) {
		b->limited++;
		return false;
	}
	b->credit -= 1000;
	b->admitted++;
	ring[b->next] = (struct wan_target){ .addr = *addr, .until = now + ms };
	b->next = (b->next + 1) % slots;
	return true;
}

static inline bool lan_admit(struct lan_limit *l, const struct in6_addr *addr, uint64_t now)
{
	return ns_admit(&l->budget, l->targets, sizeof(l->targets) / sizeof(*l->targets),
			LAN_NS_RATE, LAN_NS_BURST, LAN_NS_MS, addr, now);
}

static inline bool dad_admit(struct dad_limit *d, const struct in6_addr *addr, uint64_t now)
{
	return ns_admit(&d->budget, d->targets, sizeof(d->targets) / sizeof(*d->targets),
			DAD_RATE, DAD_BURST, DAD_MS, addr, now);
}

static inline bool wan_admit(struct wan_ns *w, bool tx, const struct in6_addr *addr,
			     uint64_t now)
{
	if (tx)
		return ns_admit(&w->out, w->outgoing, sizeof(w->outgoing) / sizeof(*w->outgoing),
				WAN_OUT_RATE, WAN_OUT_BURST, WAN_OUT_MS, addr, now);
	return ns_admit(&w->in, w->incoming, sizeof(w->incoming) / sizeof(*w->incoming),
			WAN_IN_RATE, WAN_IN_BURST, WAN_IN_MS, addr, now);
}

/* A kernel NS is either a unicast NUD request or solicited-node multicast. */
static inline bool wan_ns_destination(const struct in6_addr *dst, const struct in6_addr *target)
{
	static const uint8_t prefix[13] = { 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff };

	return IN6_ARE_ADDR_EQUAL(dst, target) ||
	       (!memcmp(dst, prefix, 13) && !memcmp(dst->s6_addr + 13, target->s6_addr + 13, 3));
}
