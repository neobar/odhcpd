/* SPDX-License-Identifier: GPL-2.0-only */
/* Run the production write boundary with a fake kernel and path context. */
#include <assert.h>
#include "../../src/ndp-internal.h"

static unsigned calls;
static bool valid;

bool prime_repair_context(int lan, int wan, const struct in6_addr *gw, const struct in6_addr *addr)
{
	(void)gw;
	(void)addr;
	return valid && lan == 11 && wan == 5;
}

int netlink_relay_create(const struct in6_addr *addr, const uint8_t *mac, int index, unsigned part)
{
	(void)addr;
	(void)mac;
	assert(index == 11 && part == RELAY_LAN);
	calls++;
	return 0;
}

static struct relay_event apply(struct relay_audit *a, struct prime_entry *e, time_t now)
{
	struct relay_event ev = {
		.addr = e->addr, .when = now, .decision = REPAIR_APPLY, .part = RELAY_LAN,
	};
	relay_record_step(a, e, &ev);
	return ev;
}

int main(void)
{
	struct relay_audit a = { .lan = 11, .wan = 5, .repair = true };
	struct prime_entry e = { .evidence = 1U << PRIME_SOURCE, .last_client_activity = 100,
				 .mac = { 2, 3 } };
	struct prime_observer obs = { .automatic = true, .wan = 5, .reason = PR_SCAN_TIMEOUT };
	assert(!prime_path_allows_repair(&obs));
	obs.reason = PR_VERIFIED;
	assert(prime_path_allows_repair(&obs));
	obs.wan = 0;
	assert(!prime_path_allows_repair(&obs));

	e.addr.s6_addr[15] = 2;
	assert(relay_sample(&e.relay, RELAY_PROXY | RELAY_ROUTE, 100) == RELAY_GAP);
	e.relay.reply = 101;
	assert(relay_sample(&e.relay, RELAY_PROXY | RELAY_ROUTE, 102) == RELAY_NEEDED);
	struct relay_event ev = apply(&a, &e, 102);
	assert(ev.decision == REPAIR_APPLY && ev.result == RESULT_SKIPPED);
	assert(ev.part == RELAY_LAN && !strcmp(ev.reason, "context_changed"));
	assert(a.guard_blocked == 1 && !a.blocked && !a.attempts && !calls);
	assert(!e.relay.attempted && !a.pending.id);

	valid = true;
	assert(!relay_mode_veto(&a) && !relay_write_veto(&a));
	a.failed = true;
	assert(!relay_fresh(&a, &e, 102));
	assert(!strcmp(relay_write_veto(&a), "snapshot_failed"));
	a.failed = false;
	assert(relay_fresh(&a, &e, 102));
	a.hold = true;
	assert(apply(&a, &e, 103).result == RESULT_SKIPPED);
	a.hold = false;
	a.dirty = true;
	assert(!relay_mode_veto(&a) && !strcmp(relay_write_veto(&a), "snapshot_changed"));
	assert(apply(&a, &e, 104).result == RESULT_SKIPPED);
	a.dirty = false;
	assert(!calls && !a.pending.id);
	ev = apply(&a, &e, 105);
	assert(!ev.reason && ev.result == RESULT_PENDING && a.pending.id == 4);
	assert(a.pending.part == RELAY_LAN && !memcmp(e.mac, a.pending.mac, 6));
	assert(apply(&a, &e, 106).result == RESULT_SKIPPED);
	assert(calls == 1 && a.attempts == 1 && a.acks == 1 && a.guard_blocked == 4);
	struct relay_row row = { .addr = e.addr, .mac = { 2, 3 }, .present = RELAY_ALL };
	assert(confirm_write(&a.pending, &a.log, &row, 1) == RESULT_VERIFIED);
	assert(!a.pending.id && a.log.history[3].result == RESULT_VERIFIED);
	return 0;
}
