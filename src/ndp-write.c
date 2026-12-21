/* SPDX-License-Identifier: GPL-2.0-only */
#include "ndp-internal.h"

static const char *write_veto(const struct relay_audit *a, const struct prime_entry *e, time_t now)
{
	const char *reason = relay_write_veto(a);

	if (reason)
		return reason;
	if (!relay_tracked(a, e, now))
		return "untracked";
	if (!relay_needed(&e->relay, now))
		return "no_longer_needed";
	if (!prime_repair_context(a->lan, a->wan, &a->gateway, &e->addr))
		return "context_changed";
	return NULL;
}

static void apply_step(struct relay_audit *a, struct prime_entry *e, struct relay_event *ev,
		       time_t now)
{
	unsigned part = ev->part;

	/* Keep the plan for diagnostics. A veto is not a kernel attempt. */
	ev->reason = write_veto(a, e, now);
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

/* Keep an acknowledged write independent of the display history. */
void relay_record_step(struct relay_audit *a, struct prime_entry *e, struct relay_event *ev)
{
	if (ev->decision == REPAIR_APPLY)
		apply_step(a, e, ev, ev->when);

	uint64_t id = audit_event_emit(&a->log, *ev);
	if (ev->result == RESULT_PENDING) {
		a->pending = (struct pending_write){ .id = id, .addr = e->addr, .part = ev->part };
		memcpy(a->pending.mac, e->mac, 6);
	}
}
