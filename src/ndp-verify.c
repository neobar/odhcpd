/* SPDX-License-Identifier: GPL-2.0-only */
#include "ndp-verify.h"

uint16_t verify_checksum(const uint8_t *p, size_t n)
{
	uint32_t sum = n - 40 + 58;

	for (size_t i = 8; i < n; i += 2)
		sum += (p[i] << 8) + (i + 1 < n ? p[i+1] : 0);
	while (sum >> 16)
		sum = (sum & 65535) + (sum >> 16);
	return (uint16_t)~sum;
}

bool verify_packet(const uint8_t *p, size_t n)
{
	return n >= 48 && p[0] >> 4 == 6 && p[6] == 58 && !p[41] &&
	       n == 40U + (p[4] << 8) + p[5] && !verify_checksum(p, n);
}

bool verify_na(const uint8_t *p, size_t n, const struct in6_addr *target,
			     const struct in6_addr *source, const uint8_t *mac)
{
	if (n < 64 || p[40] != 136 || p[7] != 255 || !(p[44] & 0x40) ||
	    p[8] == 0xff || !memcmp(p + 8, (uint8_t[16]){}, 16) ||
	    memcmp(p + 24, source, 16) || memcmp(p + 48, target, 16))
		return false;
	for (size_t i = 64; i < n;) {
		if (n - i < 8 || !p[i+1] || 8U * p[i+1] > n - i ||
		    (p[i] == 2 && (p[i+1] != 1 || memcmp(p + i + 2, mac, 6))))
			return false;
		i += 8U * p[i+1];
	}
	return true;
}

bool verify_echo(const uint8_t *p, size_t n, const struct in6_addr *gateway,
			       const struct in6_addr *client, const uint8_t *token)
{
	return n == 56 && p[40] == 129 && !memcmp(p + 8, gateway, 16) &&
	       !memcmp(p + 24, client, 16) && !memcmp(p + 44, token, 12);
}

/* Caller has checked the receiving interface, Ethernet source and checksum. */
bool verify_router_na(const uint8_t *p, size_t n, const struct in6_addr *target,
				    const struct in6_addr *source, const uint8_t *mac)
{
	return verify_na(p, n, target, source, mac) && (p[44] & 0x80) && !memcmp(p + 8, target, 16);
}
