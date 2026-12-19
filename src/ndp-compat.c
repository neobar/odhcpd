/* SPDX-License-Identifier: GPL-2.0-only */
#include <errno.h>
#include <linux/netlink.h>
#include <netpacket/packet.h>
#include <sys/socket.h>
#include "ndp-compat.h"

bool ndp_strict_dump(int fd)
{
#ifdef NETLINK_GET_STRICT_CHK
	return !setsockopt(fd, SOL_NETLINK, NETLINK_GET_STRICT_CHK, &(int){1}, sizeof(int));
#else
	return false;
#endif
}

/* 1 = kernel filter, 0 = userspace only, -1 = socket error. */
int ndp_packet_types(int fd, bool master)
{
#ifdef PACKET_RECV_TYPE
	int types = (1 << PACKET_HOST) | (1 << PACKET_MULTICAST);
	if (master)
		types |= 1 << PACKET_OUTGOING;
	if (!setsockopt(fd, SOL_PACKET, PACKET_RECV_TYPE, &types, sizeof(types)))
		return 1;
	if (errno != ENOPROTOOPT && errno != EOPNOTSUPP)
		return -1;
#endif
	return 0;
}
