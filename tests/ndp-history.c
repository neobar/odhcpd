/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include "../src/ndp-repair.h"

int main(void)
{
	struct audit_log log = {};
	struct relay_row row = { .mac = { 2 }, .present = RELAY_ROUTE };
	row.addr.s6_addr[0] = 0x20;
	struct relay_event event = { .addr = row.addr, .part = RELAY_ROUTE, .result = RESULT_PENDING };
	struct pending_write pending = { .addr = row.addr, .mac = { 2 }, .part = RELAY_ROUTE };

	pending.id = audit_event_emit(&log, event);
	for (unsigned i = 0; i < RELAY_HISTORY; i++)
		audit_event_emit(&log, (struct relay_event){ .kind = RELAY_EXPIRED_WAITING_LAN });
	assert(confirm_write(&pending, &log, &row, 1) == RESULT_VERIFIED);
	assert(!pending.id && log.history[0].kind == RELAY_EXPIRED_WAITING_LAN);
	assert(log.history[0].result == RESULT_NONE);
	assert(confirm_write(&pending, &log, &row, 1) == RESULT_NONE);

	event.part = RELAY_PROXY;
	pending.id = audit_event_emit(&log, event);
	pending.addr = row.addr;
	pending.mac[0] = 2;
	pending.part = RELAY_PROXY;
	assert(confirm_write(&pending, &log, &row, 1) == RESULT_MISSING);
	assert(log.history[1].result == RESULT_MISSING);
	event.part = RELAY_ROUTE;
	pending.id = audit_event_emit(&log, event);
	pending.addr = row.addr;
	pending.part = RELAY_ROUTE;
	assert(confirm_write(&pending, &log, &row, 1) == RESULT_UNKNOWN);
	assert(log.history[2].result == RESULT_UNKNOWN);
	pending.id = audit_event_emit(&log, event);
	pending.addr = row.addr;
	pending.mac[0] = 2;
	pending.part = RELAY_ROUTE;
	assert(confirm_write(&pending, &log, NULL, 0) == RESULT_UNKNOWN);
	assert(log.history[3].result == RESULT_UNKNOWN);
	return 0;
}
