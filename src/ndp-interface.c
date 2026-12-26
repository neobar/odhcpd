/**
 * Copyright (C) 2012-2013 Steven Barth <steven@midlink.org>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License v2 as published by
 * the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 */

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <errno.h>

#include <fcntl.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <net/ethernet.h>
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <netpacket/packet.h>

#include <linux/filter.h>
#include <linux/neighbour.h>

#include "dhcpv6.h"
#include "odhcpd.h"
#include "ndp-prime.h"
#include "relay-buffer.h"
#include "ndp-compat.h"
#include "ndp-wan.h"
#include "ndp-ns.h"
#include "ndp-internal.h"

static bool close_sockets(struct interface *iface)
{
	bool dump_neigh = false;

	if (iface->ndp_ping_fd >= 0) {
		close(iface->ndp_ping_fd);
		iface->ndp_ping_fd = -1;
	}

	if (iface->ndp_event.uloop.fd >= 0) {
		uloop_fd_delete(&iface->ndp_event.uloop);
		close(iface->ndp_event.uloop.fd);
		iface->ndp_event.uloop.fd = -1;

		dump_neigh = true;
	}

	return dump_neigh;
}

void ndp_update_master(struct interface *iface, int old_master, bool enabled)
{
	/* Reconcile the old master even when setup failed or the role changed. */
	if (old_master && (!enabled || !iface->master || old_master != iface->ifindex))
		prime_reset_master(old_master, NULL);
	if (enabled && iface->master && iface->wan_ns) {
		struct wan_ns *w = iface->wan_ns;
		uint8_t mac[6];
		bool valid = !odhcpd_get_mac(iface, mac);
		if (old_master == iface->ifindex &&
		    (!valid || !w->mac_valid || memcmp(mac, w->master_mac, sizeof(mac))))
			prime_reset_master(old_master, NULL);
		if (valid)
			memcpy(w->master_mac, mac, sizeof(mac));
		w->mac_valid = valid;
	}
}

int ndp_setup_interface(struct interface *iface, bool enable)
{
	/* Filter ICMPv6 messages of type neighbor solicitation */
	static const struct sock_filter bpf[] = {
		/* ETH_P_ALL is required to receive locally generated WAN NS. */
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IPV6, 0, 5),
		/* Queue optimization only. ndp_ns_parse validates the packet independently. */
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, offsetof(struct ip6_hdr, ip6_nxt)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (IPPROTO_ICMPV6 << 8) | 255, 0, 3),
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, sizeof(struct ip6_hdr) +
			 offsetof(struct icmp6_hdr, icmp6_type)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ND_NEIGHBOR_SOLICIT << 8, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 0xffffffff),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	static const struct sock_fprog bpf_prog = {
		.len = ARRAY_SIZE(bpf),
		.filter = (struct sock_filter *)bpf,
	};

	int old_master = iface->wan_ns ? iface->ndp_sock_ifindex : 0;
	int ret = 0, procfd;
	bool dump_neigh = false, keep;
	int sndbuf = ndp_send_request(iface->master, iface->ndp_sndbuf_kib);
	char procbuf[64];

	enable = enable && (iface->ndp == MODE_RELAY);

	/*
	 * Keep the existing sockets if the device, master role and send buffer match.
	 * Re-creating them would drop the packets still queued in the old ones.
	 */
	keep = enable && iface->ndp_event.uloop.fd >= 0 && iface->ndp_ping_fd >= 0 &&
	       iface->ndp_sock_ifindex == iface->ifindex &&
	       iface->ndp_sock_sndbuf == sndbuf && iface->ndp_sock_master == iface->master;

	snprintf(procbuf, sizeof(procbuf), "/proc/sys/net/ipv6/conf/%s/proxy_ndp", iface->ifname);
	procfd = open(procbuf, O_WRONLY);

	if (procfd < 0) {
		if (enable || iface->ndp_event.uloop.fd >= 0)
			warn("Cannot open %s: %m", procbuf);
		ret = -1;
		goto out;
	}

	if (enable || iface->ndp_event.uloop.fd >= 0) {
		ssize_t n = write(procfd, enable ? "1\n" : "0\n", 2);
		if (n != 2) {
			warn("Cannot set %s to %d: %s", procbuf, enable,
			     n < 0 ? strerror(errno) : "short write");
			ret = -1;
			if (enable)
				goto out;
		}
	}
	if (keep)
		goto out;

	dump_neigh = close_sockets(iface);

	if (enable) {
		struct sockaddr_ll ll;
		struct packet_mreq mreq;
		uint16_t protocol = htons(iface->master ? ETH_P_ALL : ETH_P_IPV6);
		struct icmp6_filter filt;
		int val = 2;

		/* Open ICMPv6 socket */
		iface->ndp_ping_fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6);
		if (iface->ndp_ping_fd < 0) {
			error("socket(AF_INET6): %m");
			ret = -1;
			goto out;
		}

		if (sndbuf) {
			int actual = relay_buffer(iface->ndp_ping_fd, SO_SNDBUF, sndbuf);

			if (actual < 0)
				warn("NDP SO_SNDBUF on %s: %m", iface->ifname);
			else if (actual < 2 * sndbuf)
				warn("NDP SO_SNDBUF on %s limited to %d bytes", iface->ifname, actual);
			else
				info("NDP SO_SNDBUF on %s: %d bytes", iface->ifname, actual);
		}

		if (setsockopt(iface->ndp_ping_fd, SOL_SOCKET, SO_BINDTODEVICE,
			       iface->ifname, strlen(iface->ifname)) < 0) {
			error("setsockopt(SO_BINDTODEVICE): %m");
			ret = -1;
			goto out;
		}

		if (setsockopt(iface->ndp_ping_fd, IPPROTO_RAW, IPV6_CHECKSUM,
			       &val, sizeof(val)) < 0) {
			error("setsockopt(IPV6_CHECKSUM): %m");
			ret = -1;
			goto out;
		}

		/* This is required by RFC 4861 */
		val = 255;
		if (setsockopt(iface->ndp_ping_fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS,
			       &val, sizeof(val)) < 0) {
			error("setsockopt(IPV6_MULTICAST_HOPS): %m");
			ret = -1;
			goto out;
		}

		if (setsockopt(iface->ndp_ping_fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS,
			       &val, sizeof(val)) < 0) {
			error("setsockopt(IPV6_UNICAST_HOPS): %m");
			ret = -1;
			goto out;
		}

		/* Filter all packages, we only want to send */
		ICMP6_FILTER_SETBLOCKALL(&filt);
		if (setsockopt(iface->ndp_ping_fd, IPPROTO_ICMPV6, ICMP6_FILTER,
			       &filt, sizeof(filt)) < 0) {
			error("setsockopt(ICMP6_FILTER): %m");
			ret = -1;
			goto out;
		}

		/* Protocol zero prevents cross-interface delivery during setup. */
		iface->ndp_event.uloop.fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (iface->ndp_event.uloop.fd < 0) {
			error("socket(AF_PACKET): %m");
			ret = -1;
			goto out;
		}

		int filtered = ndp_packet_types(iface->ndp_event.uloop.fd, iface->master);
		if (filtered < 0) {
			error("setsockopt(PACKET_RECV_TYPE): %m");
			ret = -1;
			goto out;
		}
		iface->ndp_packet_filter = filtered;

		if (setsockopt(iface->ndp_event.uloop.fd, SOL_SOCKET, SO_ATTACH_FILTER,
			       &bpf_prog, sizeof(bpf_prog))) {
			error("setsockopt(SO_ATTACH_FILTER): %m");
			ret = -1;
			goto out;
		}

		memset(&ll, 0, sizeof(ll));
		ll.sll_family = AF_PACKET;
		ll.sll_ifindex = iface->ifindex;
		ll.sll_protocol = protocol;

		if (bind(iface->ndp_event.uloop.fd, (struct sockaddr*)&ll, sizeof(ll)) < 0) {
			error("bind(): %m");
			ret = -1;
			goto out;
		}

		memset(&mreq, 0, sizeof(mreq));
		mreq.mr_ifindex = iface->ifindex;
		mreq.mr_type = PACKET_MR_ALLMULTI;
		mreq.mr_alen = ETH_ALEN;

		if (setsockopt(iface->ndp_event.uloop.fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
				&mreq, sizeof(mreq)) < 0) {
			error("setsockopt(PACKET_ADD_MEMBERSHIP): %m");
			ret = -1;
			goto out;
		}

		if (iface->master) {
			struct wan_ns *w = calloc(1, sizeof(*w));

			if (!w) {
				error("Cannot allocate WAN NS counters on %s", iface->name);
				ret = -1;
				goto out;
			}
			/* A socket replacement alone does not change the device.
			 * Retain the previous identity for ndp_update_master(). */
			if (old_master == iface->ifindex && iface->wan_ns) {
				w->mac_valid = iface->wan_ns->mac_valid;
				memcpy(w->master_mac, iface->wan_ns->master_mac, sizeof(w->master_mac));
			}
			free(iface->wan_ns);
			iface->wan_ns = w;
		} else {
			free(iface->lan_ns);
			iface->lan_ns = calloc(1, sizeof(*iface->lan_ns));
			if (!iface->lan_ns) {
				error("Cannot allocate LAN NS budget on %s", iface->name);
				ret = -1;
				goto out;
			}
		}
		iface->dad_limit = (struct dad_limit){};
		iface->ndp_event.owner = iface;
		iface->ndp_event.handle_dgram = ndp_handle_solicit;
		if (odhcpd_register(&iface->ndp_event)) {
			error("Cannot register NDP listener on %s: %m", iface->name);
			ret = -1;
			goto out;
		}
		iface->ndp_sock_ifindex = iface->ifindex;
		iface->ndp_sock_sndbuf = sndbuf;
		iface->ndp_sock_master = iface->master;

		/* If we already were enabled dump is unnecessary, if not do dump */
		if (!dump_neigh)
			netlink_dump_neigh_table(false);
		else
			dump_neigh = false;
	}

	if (dump_neigh)
		netlink_dump_neigh_table(true);

 out:
	if (ret < 0)
		close_sockets(iface);

	ndp_update_master(iface, old_master, enable && !ret);
	if (!enable || ret || iface->master) {
		free(iface->lan_ns);
		iface->lan_ns = NULL;
	}
	if (!enable || ret || !iface->master) {
		free(iface->wan_ns);
		iface->wan_ns = NULL;
	}
	prime_setup(iface, enable && !ret && !ndp_is_master_dev(iface->ifindex));

	if (procfd >= 0)
		close(procfd);

	return ret;
}
