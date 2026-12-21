/* SPDX-License-Identifier: GPL-2.0-only */
#include "ndp-repair.h"

void relay_reset(struct relay_state *s)
{
	*s = (struct relay_state){};
}

static bool recent_reply(const struct relay_state *s, time_t now)
{
	return s->reply && now - s->reply < RELAY_REPLY_S;
}

/* A single missing snapshot never authorizes a repair. Require a new solicited
 * LAN NA after the gap opened, and a second complete snapshot. */
enum relay_transition relay_sample(struct relay_state *s, unsigned present, time_t now)
{
	unsigned old = s->missing;

	unsigned missing = RELAY_ALL & ~present;
	if (!missing)
		relay_reset(s);
	s->known = true;
	s->sampled = now;
	s->missing = missing;
	if (!missing)
		return old ? RELAY_RESTORED : RELAY_SAME;
	if (!old) {
		s->since = now;
		s->reply = 0;
		return RELAY_GAP;
	}
	if (!s->requested && now > s->since && recent_reply(s, now)) {
		s->requested = true;
		return RELAY_NEEDED;
	}
	return old != s->missing ? RELAY_CHANGED : RELAY_SAME;
}

bool relay_current(const struct relay_state *s, time_t now)
{
	return s->known && now - s->sampled < RELAY_SNAPSHOT_S;
}

bool relay_needed(const struct relay_state *s, time_t now)
{
	return s->missing && relay_current(s, now) && s->requested && recent_reply(s, now);
}

enum repair_decision repair_plan(struct relay_state *s, time_t now, bool enabled,
				 bool blocked, bool defer, unsigned *part)
{
	enum repair_decision decision;

	*part = 0;
	if (!s->missing || !relay_current(s, now))
		decision = REPAIR_NONE;
	else if (blocked)
		decision = REPAIR_BLOCKED;
	else if (!relay_needed(s, now))
		decision = REPAIR_WAIT;
	else {
		unsigned next = (s->missing & RELAY_LAN) ? RELAY_LAN :
				(s->missing & RELAY_ROUTE) ? RELAY_ROUTE : RELAY_PROXY;
		if (s->attempted & next)
			decision = REPAIR_BLOCKED;
		else if (!enabled && (s->previewed & next))
			decision = REPAIR_NONE;
		else {
			*part = next;
			decision = !enabled ? REPAIR_PREVIEW : defer ? REPAIR_DEFER : REPAIR_APPLY;
		}
	}
	s->last_decision = decision;
	return decision;
}

uint64_t audit_event_emit(struct audit_log *log, struct relay_event event)
{
	log->history[log->total % RELAY_HISTORY] = event;
	return ++log->total;
}

enum repair_result confirm_write(struct pending_write *pending, struct audit_log *log,
				 const struct relay_row *rows, unsigned count)
{
	if (!pending->id)
		return RESULT_NONE;
	enum repair_result result = RESULT_UNKNOWN;
	for (unsigned i = 0; i < count; i++) {
		if (IN6_ARE_ADDR_EQUAL(&rows[i].addr, &pending->addr) &&
		    !memcmp(rows[i].mac, pending->mac, 6)) {
			result = (rows[i].present & pending->part) ? RESULT_VERIFIED : RESULT_MISSING;
			break;
		}
	}

	/* The display ring can wrap between acknowledgement and read-back. */
	if (log->total - pending->id < RELAY_HISTORY)
		log->history[(pending->id - 1) % RELAY_HISTORY].result = result;
	*pending = (struct pending_write){};
	return result;
}
