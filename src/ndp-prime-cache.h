/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include "ndp-limits.h"

#include <string.h>
#include "ndp-verify.h"
#include "ndp-integrity.h"

struct prime_entry {
	struct verification check;
	struct relay_state relay;
	struct in6_addr addr;
	uint8_t mac[6], claimant[6];
	time_t first, last_observation, prefix_deadline, last_verified;
	time_t last_client_activity, last_dad, last_neighbor_update, last_conflict;
	unsigned int evidence;
	bool neighbor, conflict;
};

/* A bounded cache per downstream interface. No entry authorizes a proxy. */
struct prime_cache {
	struct prime_entry entries[PRIME_CAPACITY];
	unsigned int count;
	uint64_t discovered, expired, full, conflicts, lost, learned, dad, sources;
};

/* Use evidence bits rather than timestamp zero as the absence marker. */
bool prime_has_client(const struct prime_entry *entry);

bool prime_active(const struct prime_entry *entry, time_t now);

bool prime_client_on_path(const struct prime_entry *entry, const struct in6_addr *gateway, time_t now);

/* Keep discovery evidence through a short prefix withdrawal, never the
 * authority to send or repair. Repeated misses must not extend the grace. */
bool prime_prefix_update(struct prime_entry *e, bool present, time_t now);

void prime_expire(struct prime_cache *cache, time_t now);

/* Snapshot the last observed gap before the ordinary inactivity reset.
 * A returning client can cross the idle deadline before the next tick. */
unsigned prime_expired_wait(const struct prime_entry *e, time_t now);

/* Return the missing parts of a wait ended by reactivation, if any. */
unsigned prime_record(struct prime_cache *cache, const struct in6_addr *addr,
				const uint8_t *mac, enum prime_event event, time_t now);

/* A validated solicited LAN NA renews both retention and client activity.
 * The address has been confirmed on link even if it originated no packet. */
void prime_renew(struct prime_entry *entry, time_t now);
