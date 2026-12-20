/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include "../src/ndp-ns.h"
#include <arpa/inet.h>
#include "../src/ndp-verify.h"

static void checksum(uint8_t *p, size_t n)
{
	p[5] = n - 40;
	p[42] = p[43] = 0;
	uint16_t sum = verify_checksum(p, n);
	p[42] = sum >> 8;
	p[43] = sum;
}

int main(void)
{
	struct ndp_ns ns;
	uint8_t p[80] = { [0] = 0x60, [6] = 58, [7] = 255,
		[40] = 135, [64] = 1, [65] = 1, [66] = 2, [71] = 1 };

	assert(inet_pton(AF_INET6, "2001:db8::1", p + 8) == 1);
	assert(inet_pton(AF_INET6, "2001:db8::2", p + 24) == 1);
	memcpy(p + 48, p + 24, 16);
	checksum(p, 64);
	assert(ndp_ns_parse(p, 64, &ns) == NS_OK);
	checksum(p, 72);
	assert(ndp_ns_parse(p, 72, &ns) == NS_OK);
	for (size_t n = 0; n < 72; n++)
		assert(ndp_ns_parse(p, n, &ns) == NS_TRUNCATED);
	p[7]--;
	assert(ndp_ns_parse(p, 72, &ns) == NS_HEADER);
	p[7]++;
	p[42] ^= 1;
	assert(ndp_ns_parse(p, 72, &ns) == NS_CHECKSUM);
	p[63]++;
	checksum(p, 72);
	assert(ndp_ns_parse(p, 72, &ns) == NS_DESTINATION);
	p[63]--;
	for (unsigned n = 0; n <= 255; n++) {
		p[65] = n;
		checksum(p, 72);
		assert((ndp_ns_parse(p, 72, &ns) == NS_OK) == (n == 1));
	}
	p[65] = 1;
	checksum(p, 73);
	assert(ndp_ns_parse(p, 73, &ns) == NS_OPTION);
	p[41] = 1;
	checksum(p, 72);
	assert(ndp_ns_parse(p, 72, &ns) == NS_HEADER);
	p[41] = 0;
	assert(inet_pton(AF_INET6, "fe80::1", p + 8) == 1);
	checksum(p, 72);
	assert(ndp_ns_parse(p, 72, &ns) == NS_OK);
	p[42] ^= 1;
	assert(ndp_ns_parse(p, 72, &ns) == NS_CHECKSUM);
	assert(inet_pton(AF_INET6, "ff02::1:ff00:2", p + 24) == 1);
	checksum(p, 72);
	assert(ndp_ns_parse(p, 72, &ns) == NS_OK);
	p[42] ^= 1;
	assert(ndp_ns_parse(p, 72, &ns) == NS_CHECKSUM);
	p[39] ^= 1;
	checksum(p, 72);
	assert(ndp_ns_parse(p, 72, &ns) == NS_DESTINATION);
	p[39] ^= 1;
	assert(inet_pton(AF_INET6, "2001:db8::3", p + 8) == 1);
	for (unsigned n = 0; n < 256; n++) {
		p[65] = n;
		checksum(p, 72);
		assert((ndp_ns_parse(p, 72, &ns) == NS_OK) == (n == 1));
	}
	p[65] = 1;
	checksum(p, 72);
	for (size_t n = 0; n < 72; n++)
		assert(ndp_ns_parse(p, n, &ns) == NS_TRUNCATED);
	memset(p + 8, 0, 16);
	checksum(p, 72);
	assert(ndp_ns_parse(p, 72, &ns) == NS_OPTION); /* DAD forbids SLLA. */
	checksum(p, 64);
	assert(ndp_ns_parse(p, sizeof(p), &ns) == NS_OK && ns.is_dad && ns.multicast);
	memcpy(p + 24, p + 48, 16);
	checksum(p, 64);
	assert(ndp_ns_parse(p, 64, &ns) == NS_DESTINATION);
	const char *excluded[] = { "::", "::1", "ff02::1" };
	for (size_t i = 0; i < 3; i++) {
		assert(inet_pton(AF_INET6, excluded[i], p + 8) == 1);
		checksum(p, 72);
		assert(ndp_ns_parse(p, 72, &ns) != NS_OK);
	}
	return 0;
}
