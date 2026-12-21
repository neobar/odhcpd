/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>

enum ndp_ns_error {
	NS_OK, NS_TRUNCATED, NS_HEADER, NS_ADDRESS, NS_DESTINATION, NS_CHECKSUM, NS_OPTION
};

struct ndp_ns {
	struct in6_addr source, target;
	bool is_dad, multicast;
};

enum ndp_ns_error ndp_ns_parse(const void *packet, size_t len, struct ndp_ns *ns);
