/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

#include "ndp-prime.h"
#include <string.h>

enum relay_part { RELAY_LAN = 1, RELAY_ROUTE = 2, RELAY_PROXY = 4, RELAY_ALL = 7 };
enum relay_transition {
	RELAY_SAME, RELAY_GAP, RELAY_NEEDED, RELAY_RESTORED, RELAY_CHANGED, RELAY_EXPIRED_WAITING_LAN
};

enum repair_decision {
	REPAIR_NONE, REPAIR_WAIT, REPAIR_BLOCKED, REPAIR_PREVIEW, REPAIR_APPLY, REPAIR_DEFER
};

struct relay_state {
	time_t sampled, since, reply;
	unsigned missing;
	bool known, requested;
	enum repair_decision last_decision;
	unsigned attempted, acknowledged, previewed;
};

void relay_reset(struct relay_state *s);
enum relay_transition relay_sample(struct relay_state *s, unsigned present, time_t now);
bool relay_current(const struct relay_state *s, time_t now);
bool relay_needed(const struct relay_state *s, time_t now);
enum repair_decision repair_plan(struct relay_state *s, time_t now, bool enabled,
				 bool blocked, bool defer, unsigned *part);

#define RELAY_HISTORY 64

struct relay_row {
	struct in6_addr addr;
	uint8_t mac[6];
	unsigned present;
	bool blocked;
};

enum repair_result {
	RESULT_NONE, RESULT_PENDING, RESULT_VERIFIED, RESULT_ERROR, RESULT_MISSING, RESULT_UNKNOWN,
	RESULT_SKIPPED
};

struct relay_event {
	struct in6_addr addr;
	time_t when;
	unsigned missing, previous;
	enum relay_transition kind;
	enum repair_decision decision;
	enum repair_result result;
	const char *reason;
	unsigned part;
	int error;
};

struct audit_log {
	uint64_t total;
	struct relay_event history[RELAY_HISTORY];
};

struct pending_write {
	uint64_t id;
	struct in6_addr addr;
	uint8_t mac[6];
	unsigned part;
};

uint64_t audit_event_emit(struct audit_log *log, struct relay_event event);
enum repair_result confirm_write(struct pending_write *pending, struct audit_log *log,
				 const struct relay_row *rows, unsigned count);
