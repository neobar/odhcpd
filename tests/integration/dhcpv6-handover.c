/* SPDX-License-Identifier: GPL-2.0-only */
/* Exercise the IA handler and real lease lists without starting a daemon. */
#include <assert.h>
#include "../../src/dhcpv6.h"
#include "../../src/statefiles.h"

static struct lease_cfg host = { .hostid = 0x123 };

struct lease_cfg *config_find_lease_cfg_by_duid_and_iaid(const struct interface *iface,
		const uint8_t *duid, uint16_t len, uint32_t iaid)
{
	assert(len == 10 && iaid == 1);
	return duid[9] == 1 || duid[9] == 2 ? &host : NULL;
}

/* Isolate the fixture from configuration, time, state files and the kernel. */
struct lease_cfg *config_find_lease_cfg_by_mac(const struct interface *iface, const uint8_t *mac)
{
	return NULL;
}
struct lease_cfg *config_find_lease_cfg_by_hostid(const struct interface *iface, uint64_t id)
{
	return id == host.hostid ? &host : NULL;
}
struct addr6_rec *addr6_rec_find(struct interface *iface, const struct in6_addr *addr)
{
	return NULL;
}
void statefiles_dirty(struct interface *iface) {}
void db_flush_iface(struct interface *iface) {}
void __iflog(int level, const char *fmt, ...) {}
time_t odhcpd_time(void) { return 100; }
void odhcpd_hexlify(char *dst, const uint8_t *src, size_t len) { *dst = 0; }
void odhcpd_urandom(void *p, size_t len) { memset(p, 0, len); }
bool odhcpd_hostname_valid(const char *name) { return false; }
void odhcpd_enum_addr6(struct dhcpv6_lease *a, time_t now, odhcpd_enum_addr6_cb_t cb, void *arg) {}
int odhcpd_bmemcmp(const void *a, const void *b, size_t bits)
{
	assert(bits == 0 || bits == 64);
	return memcmp(a, b, bits / 8);
}
int netlink_setup_route(const struct in6_addr *addr, int len, int index,
			const struct in6_addr *gw, uint32_t metric, bool add)
{
	abort();
}

static void request(struct interface *iface, uint8_t type, uint8_t client, uint8_t expected)
{
	uint8_t packet[] = {
		type, 0, 0, 1,
		0, DHCPV6_OPT_CLIENTID, 0, 10, 0, 3, 0, 1, 2, 0, 0, 0, 0, client,
		0, DHCPV6_OPT_IA_NA, 0, 12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
	};
	struct sockaddr_in6 peer = { .sin6_family = AF_INET6 };
	uint8_t response[512];

	assert(dhcpv6_ia_handle_IAs(response, sizeof(response), iface, &peer,
				    packet, packet + sizeof(packet)) > 0);
	struct list_head *head = &host.dhcpv6_leases;
	assert(!list_empty(head) && head->next == head->prev);
	struct dhcpv6_lease *a = list_first_entry(head, struct dhcpv6_lease, lease_cfg_list);
	assert(a->assigned_host_id == host.hostid && a->duid_len == 10 && a->duid[9] == expected);
}

int main(void)
{
	struct odhcpd_ipaddr prefix = { .prefix_len = 64, .preferred_lt = 2000, .valid_lt = 4000 };
	struct interface iface = { .name = "lan", .dhcpv6 = MODE_SERVER, .dhcpv6_na = true,
		.addr6 = &prefix, .addr6_len = 1, .dhcpv6_hostid_len = 64 };
	prefix.addr.in6.s6_addr[0] = 0x20;
	INIT_LIST_HEAD(&iface.ia_assignments);
	INIT_LIST_HEAD(&host.dhcpv6_leases);
	assert(!dhcpv6_ia_setup_interface(&iface, true));
	request(&iface, DHCPV6_MSG_REQUEST, 1, 1);
	request(&iface, DHCPV6_MSG_RENEW, 2, 1);
	request(&iface, DHCPV6_MSG_SOLICIT, 2, 2);
	request(&iface, DHCPV6_MSG_REQUEST, 1, 1);
	request(&iface, DHCPV6_MSG_REBIND, 2, 2);
	assert(!dhcpv6_ia_setup_interface(&iface, false));
	assert(list_empty(&host.dhcpv6_leases));
	return 0;
}
