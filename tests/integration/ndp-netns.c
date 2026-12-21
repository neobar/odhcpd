/* SPDX-License-Identifier: GPL-2.0-only */
/* A private Linux network namespace and two nonpersistent TAPs. No bridge,
 * forwarding, external peer or changes to the parent network namespace. */
#include <assert.h>
#include "../../src/ndp-internal.h"
#include <arpa/inet.h>
#include <linux/ipv6.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <linux/neighbour.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <unistd.h>

#undef main
struct config config = { .log_level = LOG_WARNING };
struct avl_tree interfaces;
static int ctl;
static unsigned failures;
static struct in6_addr target;

void reload_services(struct interface *iface)
{
	assert(!ndp_setup_interface(iface, true));
}

static int compare(const void *a, const void *b, void *priv)
{
	(void)priv;
	return strcmp(a, b);
}

static int tap(struct interface *iface, char *name)
{
	struct ifreq req = { .ifr_flags = IFF_TAP | IFF_NO_PI };
	int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);

	assert(fd >= 0);
	strcpy(req.ifr_name, name);
	assert(!ioctl(fd, TUNSETIFF, &req));
	req.ifr_flags = IFF_UP;
	assert(!ioctl(ctl, SIOCSIFFLAGS, &req));
	iface->name = iface->ifname = name;
	iface->ifindex = if_nametoindex(name);
	assert(iface->ifindex > 0);
	iface->avl.key = name;
	iface->ndp = MODE_RELAY;
	iface->ndp_event.uloop.fd = iface->ndp_ping_fd = -1;
	assert(!avl_insert(&interfaces, &iface->avl));
	return fd;
}

static void count_failed(unsigned long event, struct netevent_handler_info *ev)
{
	if (event == NETEV_NEIGH6_ADD && ev->neigh.notification &&
	    (ev->neigh.state & NUD_FAILED) && IN6_ARE_ADDR_EQUAL(&ev->neigh.dst.in6, &target))
		failures++;
}

int main(void)
{
	if (unshare(CLONE_NEWNET)) {
		if (errno == EPERM || errno == EINVAL)
			return 77;
		return 1;
	}
	assert(!if_nametoindex("ndpwan") && !if_nametoindex("ndplan"));
	ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	assert(ctl >= 0 && !uloop_init());
	avl_init(&interfaces, compare, false, NULL);
	struct interface wan = { .master = true }, lan = { .ndp_prime = true };
	int uplink = tap(&wan, "ndpwan"), downlink = tap(&lan, "ndplan");
	int addr_fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct in6_ifreq req = { .ifr6_ifindex = lan.ifindex, .ifr6_prefixlen = 64 };
	assert(inet_pton(AF_INET6, "2001:db8:1::1", &req.ifr6_addr) == 1);
	assert(addr_fd >= 0 && !ioctl(addr_fd, SIOCSIFADDR, &req));
	close(addr_fd);
	sleep(3); /* Let DAD finish before subscribing to notifications. */
	struct odhcpd_ipaddr prefix = { .prefix_len = 64, .preferred_lt = UINT32_MAX };
	assert(inet_pton(AF_INET6, "2001:db8:1::2", &prefix.addr.in6) == 1);
	assert(inet_pton(AF_INET6, "2001:db8:1::3", &target) == 1);
	wan.addr6 = &prefix;
	wan.addr6_len = 1;
	struct netevent_handler watch = { .cb = count_failed };
	assert(!odhcpd_init_io() && !ndp_init() && !netlink_add_netevent_handler(&watch));
	assert(!ndp_setup_interface(&wan, true) && !ndp_setup_interface(&lan, true));
	assert(lan.prime && wan.wan_ns && wan.wan_ns->mac_valid);
	ndp_flight_start(&lan.prime->flights, wan.ifindex, &target, ndp_flight_ms());
	assert(!ndp_setup_interface(&wan, true) && !lan.flight_resets.entries);
	/* Force a successful socket rebuild on the same device. */
	close(wan.ndp_ping_fd);
	wan.ndp_ping_fd = -1;
	assert(!ndp_setup_interface(&wan, true) && wan.ndp_ping_fd >= 0);
	assert(!lan.flight_resets.entries);
	lan.prime_bootstrap = !lan.prime_bootstrap;
	assert(!ndp_setup_interface(&lan, true) && lan.prime);
	assert(lan.flight_resets.by_reason[NDP_RESET_CONFIG] == 1);
	assert(lan.flight_resets.entries == 1 && !lan.prime->flights.started);

	/* An unanswered peer drives real INCOMPLETE -> FAILED notifications.
	 * Join shortly before the failure. Only the first may schedule a retry. */
	struct sockaddr_in6 dst = { .sin6_family = AF_INET6, .sin6_addr = target, .sin6_port = htons(9) };
	int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	assert(fd >= 0 && sendto(fd, "x", 1, 0, (void *)&dst, sizeof(dst)) == 1);
	struct ndp_flights *f = &lan.prime->flights;
	uint64_t start = ndp_flight_ms();
	ndp_flight_start(f, wan.ifindex, &target, start);
	while (!failures && ndp_flight_ms() - start < 5000) {
		uint64_t now = ndp_flight_ms();
		if (now - start >= 2500 && !f->merged)
			assert(ndp_flight_join(f, lan.ifindex, wan.ifindex, &target, now, netlink_incomplete));
		uloop_run_timeout(20);
	}
	assert(failures == 1 && f->merged == 1 && f->retries == 1);
	assert(wan.wan_ns->in.probes == 1 && !wan.wan_ns->in.errors);
	assert(!ndp_flight_active(f, ndp_flight_ms()));
	while (failures < 2 && ndp_flight_ms() - start < 9000)
		uloop_run_timeout(20);
	assert(failures == 2 && f->retries == 1);
	assert(!ndp_setup_interface(&lan, false) && !lan.prime);
	assert(!ndp_setup_interface(&wan, false) && !wan.wan_ns);
	assert(lan.ndp_ping_fd == -1 && wan.ndp_event.uloop.fd == -1);
	close(fd);
	close(downlink);
	close(uplink);
	close(ctl);
	return 0;
}
