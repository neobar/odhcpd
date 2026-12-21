/* SPDX-License-Identifier: GPL-2.0-only */
#include <time.h>
#include "ndp-flight.h"

bool ndp_flight_candidate(const struct ndp_ns *ns, bool wan, bool tx)
{
	return wan && !tx && ns->multicast && !ns->is_dad &&
	       (ns->target.s6_addr[0] & 0xe0) == 0x20;
}

static struct ndp_flight *lookup(struct ndp_flights *f, const struct in6_addr *target, uint64_t now)
{
	for (unsigned i = 0; i < NDP_FLIGHT_MAX; i++) {
		struct ndp_flight *s = &f->slots[i];
		if (!s->master || !IN6_ARE_ADDR_EQUAL(&s->target, target))
			continue;
		if (now < s->until)
			return s;
		s->master = 0;
		f->expired++;
		break;
	}
	return NULL;
}

/* Called only after normal WAN admission. A timestamp alone cannot prove
 * the kernel still has work in progress. Never slide the deadline. */
bool ndp_flight_join(struct ndp_flights *f, int lan, int master, const struct in6_addr *target,
		     uint64_t now, ndp_state_query incomplete)
{
	struct ndp_flight *s = lookup(f, target, now);
	if (!s)
		return false;
	if (s->master != master) {
		s->master = 0;
		return false;
	}
	int state = incomplete(lan, target);
	if (state < 0)
		f->uncertain++;
	if (state != 1) {
		s->master = 0;
		return false;
	}
	s->joined = now;
	f->merged++;
	return true;
}

/* Expiry is lazy. Count live slots without consuming lookup statistics. */
static bool live(const struct ndp_flight *s, uint64_t now)
{
	return s->master && now < s->until;
}

unsigned ndp_flight_active(const struct ndp_flights *f, uint64_t now)
{
	unsigned active = 0;
	for (unsigned i = 0; i < NDP_FLIGHT_MAX; i++)
		active += live(&f->slots[i], now);
	return active;
}

/* Only a successful insertion can raise the peak. Count live slots while
 * finding the first vacancy so short bursts between ubus reads count too. */
void ndp_flight_start(struct ndp_flights *f, int master, const struct in6_addr *target, uint64_t now)
{
	struct ndp_flight *slot = NULL;
	unsigned active = 0;

	for (unsigned i = 0; i < NDP_FLIGHT_MAX; i++) {
		if (live(&f->slots[i], now))
			active++;
		else if (!slot)
			slot = &f->slots[i];
	}
	if (!slot) {
		f->full++;
		return;
	}
	*slot = (struct ndp_flight){ .master = master, .target = *target, .until = now + NDP_FLIGHT_MS };
	f->started++;
	if (active + 1 > f->high_watermark)
		f->high_watermark = active + 1;
}

/* A request merged just before failure may still be inside the original
 * WAN cooldown. Return its already admitted master once, then forget it. */
int ndp_flight_end(struct ndp_flights *f, const struct in6_addr *target, uint64_t now, bool failed)
{
	struct ndp_flight *s = lookup(f, target, now);
	if (!s)
		return 0;
	int master = s->master;
	s->master = 0;
	if (!failed)
		f->evidence++;
	return failed && s->joined && now - s->joined < WAN_IN_MS ? master : 0;
}

uint64_t ndp_flight_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* master == 0 selects this observer's whole table. A prefix update
 * retains targets covered by any remaining preferred /64 on that link. */
void ndp_flight_reset(struct ndp_flights *f, struct ndp_reset_stats *stats,
		      enum ndp_reset_reason reason, uint64_t now, int master,
		      ndp_keep_target keep, const struct interface *iface)
{
	unsigned removed = 0;
	for (unsigned i = 0; i < NDP_FLIGHT_MAX; i++) {
		struct ndp_flight *s = &f->slots[i];
		if (!s->master || (master && s->master != master))
			continue;
		if (now < s->until) {
			if (keep && keep(iface, &s->target))
				continue;
			removed++;
		}
		*s = (struct ndp_flight){};
	}
	if (removed) {
		stats->by_reason[reason]++;
		stats->entries += removed;
	}
}
