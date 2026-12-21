/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

#include <netinet/in.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>

struct interface;
struct blob_buf;

/* Opaque Echo payload shared by the probe sender and source filter. */
extern uint32_t ndp_probe_cookie[2];

enum ndp_view { NDP_STATUS, NDP_STATS, NDP_NEIGHBORS, NDP_RELAY_EVENTS };

enum prime_event {
	PRIME_DAD, PRIME_SOURCE, PRIME_NEIGHBOR, PRIME_LOST
};

struct nlmsghdr;
void prime_default_changed(const struct nlmsghdr *h);
void prime_netlink_loss(void);
void prime_dirty(int index, const struct in6_addr *addr);
void prime_router(int index, const struct in6_addr *addr, const uint8_t *mac, bool usable);
void prime_setup(struct interface *iface, bool enable);
void prime_observe(struct interface *iface, const struct in6_addr *addr,
		   const uint8_t *mac, enum prime_event event);
void prime_dump(struct interface *iface, struct blob_buf *buf, enum ndp_view view);
