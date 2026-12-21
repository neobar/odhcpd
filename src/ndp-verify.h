/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

#include "ndp-prime.h"
#include <string.h>

#define VERIFY_INTERVAL 300
#define VERIFY_RETRY 30

enum verify_stage { VERIFY_IDLE, WAIT_NA, SEND_ECHO, WAIT_ECHO, VERIFIED };

struct verification {
	enum verify_stage stage;
	time_t due, lan_at, gateway_at;
	struct in6_addr source;
	uint8_t token[12];
};

static inline void verification_reset(struct verification *v, time_t due)
{
	*v = (struct verification){ .due = due };
}

uint16_t verify_checksum(const uint8_t *p, size_t n);

bool verify_packet(const uint8_t *p, size_t n);

bool verify_na(const uint8_t *p, size_t n, const struct in6_addr *target,
			     const struct in6_addr *source, const uint8_t *mac);

bool verify_echo(const uint8_t *p, size_t n, const struct in6_addr *gateway,
			       const struct in6_addr *client, const uint8_t *token);

/* Caller has checked the receiving interface, Ethernet source and checksum. */
bool verify_router_na(const uint8_t *p, size_t n, const struct in6_addr *target,
				    const struct in6_addr *source, const uint8_t *mac);
