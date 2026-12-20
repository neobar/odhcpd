/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

#include <stdbool.h>
#include <sys/socket.h>

#define NDP_SNDBUF_KIB 1024
#define RTNL_RCVBUF_BYTES (4 * 1024 * 1024)

/* Linux doubles SO_*BUF requests and may silently clamp them. */
static inline int relay_buffer(int fd, int opt, int request)
{
	int actual;
	socklen_t len = sizeof(actual);

	if (setsockopt(fd, SOL_SOCKET, opt, &request, sizeof(request)) ||
	    getsockopt(fd, SOL_SOCKET, opt, &actual, &len))
		return -1;

	return actual;
}

static inline int ndp_send_request(bool master, unsigned int kib)
{
	return master ? 0 : kib * 1024;
}
