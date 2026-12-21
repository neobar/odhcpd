/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

#include "ndp-prime.h"
#include "ndp-repair.h"

bool prime_repair_context(int lan, int wan, const struct in6_addr *gateway,
			  const struct in6_addr *addr);
int netlink_relay_create(const struct in6_addr *addr, const uint8_t *mac,
			 int index, unsigned part);
struct relay_audit;
struct prime_cache;
struct prime_entry;
struct relay_audit *relay_open(struct prime_cache *cache, int lan, const struct in6_addr *gateway, bool repair);
void relay_close(struct relay_audit *audit);
void relay_expired_waiting_lan(struct relay_audit *audit, const struct in6_addr *addr,
			       unsigned missing, time_t now);
void relay_hold(struct relay_audit *audit, bool hold);
void relay_wan(struct relay_audit *audit, int wan);
void relay_schedule(struct relay_audit *audit);
