/* SPDX-License-Identifier: GPL-2.0-only */
#include "ndp-prime-cache.h"

bool prime_has_client(const struct prime_entry *entry)
{
	return entry->evidence & ((1U << PRIME_DAD) | (1U << PRIME_SOURCE));
}

bool prime_active(const struct prime_entry *entry, time_t now)
{
	return !entry->prefix_deadline && !entry->conflict && prime_has_client(entry) &&
	       now - entry->last_client_activity < PRIME_CLIENT_IDLE;
}

bool prime_client_on_path(const struct prime_entry *entry, const struct in6_addr *gateway, time_t now)
{
	return prime_active(entry, now) && !memcmp(&entry->addr, gateway, 8) &&
	       !IN6_ARE_ADDR_EQUAL(&entry->addr, gateway);
}

bool prime_prefix_update(struct prime_entry *e, bool present, time_t now)
{
	if (e->prefix_deadline && now >= e->prefix_deadline)
		return false;
	if (present) {
		e->prefix_deadline = 0;
	} else if (!e->prefix_deadline) {
		e->prefix_deadline = now + PRIME_PREFIX_GRACE;
		verification_reset(&e->check, 0);
		relay_reset(&e->relay);
	}
	return true;
}

void prime_expire(struct prime_cache *cache, time_t now)
{
	for (unsigned int i = 0; i < cache->count;) {
		const struct prime_entry *e = &cache->entries[i];

		/* Neighbor-only evidence must not keep a settled dispute forever.
		 * An otherwise stale entry still covers the conflict quiet period:
		 * cache expiry must not let a new MAC claim the address before it. */
		if (now - e->last_observation < PRIME_CACHE_IDLE &&
		    (!e->conflict || now - e->last_conflict < PRIME_CACHE_IDLE)) {
			i++;
			continue;
		}
		if (e->conflict && now - e->last_conflict < PRIME_CONFLICT_QUIET) {
			i++;
			continue;
		}
		cache->entries[i] = cache->entries[--cache->count];
		cache->expired++;
	}
}

unsigned prime_expired_wait(const struct prime_entry *e, time_t now)
{
	const struct relay_state *s = &e->relay;

	if (s->last_decision != REPAIR_WAIT || s->requested || s->reply || e->prefix_deadline ||
	    e->conflict || !prime_has_client(e) || now - e->last_client_activity < PRIME_CLIENT_IDLE)
		return 0;
	return s->missing;
}

unsigned prime_record(struct prime_cache *cache, const struct in6_addr *addr,
				const uint8_t *mac, enum prime_event event, time_t now)
{
	struct prime_entry *entry = NULL;
	unsigned expired = 0;

	if ((addr->s6_addr[0] & 0xe0) != 0x20)
		return 0;
	if (event != PRIME_LOST && (!mac || (mac[0] & 1) || !memcmp(mac, (uint8_t[6]){}, 6)))
		return 0;

	for (unsigned int i = 0; i < cache->count; i++) {
		if (IN6_ARE_ADDR_EQUAL(addr, &cache->entries[i].addr)) {
			entry = &cache->entries[i];
			break;
		}
	}

	if (entry && entry->prefix_deadline && now >= entry->prefix_deadline) {
		*entry = cache->entries[--cache->count];
		cache->expired++;
		entry = NULL;
	}
	if (event == PRIME_LOST) {
		if (entry && entry->neighbor) {
			entry->relay.reply = 0;
			verification_reset(&entry->check, 0);
			entry->neighbor = false;
			entry->last_neighbor_update = now;
			cache->lost++;
		}
		return 0;
	}

	if (!entry) {
		if (cache->count == PRIME_CAPACITY) {
			cache->full++;
			return 0;
		}
		entry = &cache->entries[cache->count++];
		*entry = (struct prime_entry){ .addr = *addr, .first = now };
		memcpy(entry->mac, mac, 6);
		cache->discovered++;
	} else if (entry->conflict || memcmp(entry->mac, mac, 6)) {
		/* Only a change of claimant restarts the quiet period. Repeated
		 * dumps cannot select an owner or renew the dispute. */
		if (!entry->conflict) {
			cache->conflicts++;
			verification_reset(&entry->check, 0);
			relay_reset(&entry->relay);
			entry->conflict = true;
			entry->neighbor = false;
		}
		if (!memcmp(entry->mac, mac, 6))
			entry->last_observation = now;
		if (memcmp(entry->claimant, mac, 6)) {
			memcpy(entry->claimant, mac, 6);
			entry->last_conflict = now;
			return 0;
		}
		if (event == PRIME_NEIGHBOR || now - entry->last_conflict < PRIME_CONFLICT_QUIET)
			return 0;

		/* Relearn from fresh client evidence, never reuse the old proof. */
		*entry = (struct prime_entry){ .addr = *addr, .first = now };
		memcpy(entry->mac, mac, 6);
	}

	/* A neighbor dump can retain a mapping but cannot prove client activity. */
	entry->last_observation = now;
	if (event == PRIME_NEIGHBOR)
		entry->last_neighbor_update = now;
	else {
		if (!prime_active(entry, now)) {
			expired = prime_expired_wait(entry, now);
			verification_reset(&entry->check, now + PRIME_LEARN_DELAY_S);
			relay_reset(&entry->relay);
		}
		entry->last_client_activity = now;
	}
	entry->evidence |= 1U << event;
	if (event == PRIME_DAD) {
		entry->last_dad = now;
		cache->dad++;
	} else if (event == PRIME_SOURCE)
		cache->sources++;
	else if (!entry->neighbor && !entry->conflict) {
		entry->neighbor = true;
		cache->learned++;
	}
	return expired;
}

void prime_renew(struct prime_entry *entry, time_t now)
{
	entry->last_observation = now;
	entry->last_client_activity = now;
}
