/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
/* Private daemon state shared with the read-only ubus serializers. */
#include "odhcpd.h"
#include "ndp-prime-cache.h"
#include "ndp-discovery.h"

struct prime_observer {
	struct ndp_flights flights;
	struct interface *iface;
	struct uloop_fd listener;
	struct uloop_timeout gc;
	struct prime_cache cache;
	struct relay_audit *audit;
	bool repair, automatic;
	struct in6_addr configured_gateway, configured_hop;
	struct prime_scan *scan;
	struct prime_path candidate, verified_path;
	time_t checked_at;
	unsigned failures, scan_streak;
	uint64_t scan_errors, unfiltered;
	bool waiting_na;
	bool bootstrap;
	uint64_t bootstrap_probes, bootstrap_failures;
	struct uloop_timeout refresh;
	enum prime_reason reason;
	time_t challenge_until;
	uint8_t challenge[12];
	int ifindex;
	uint8_t mac[6];
	uint64_t drops;
	struct uloop_fd probe;
	struct uloop_timeout tick;
	struct in6_addr gateway, hop;
	int wan;
	unsigned cursor;
	uint8_t router[6];
	uint64_t lan_probes, lan_replies, lan_timeouts;
	uint64_t gateway_probes, gateway_replies, gateway_timeouts, gateway_skipped;
	uint64_t send_errors, probe_drops;
};

enum dump_step { LAN_DUMP, ROUTE_DUMP, PROXY_DUMP };

struct relay_audit {
	struct prime_cache *cache;
	struct in6_addr gateway;
	int lan, wan;
	struct uloop_fd fd;
	struct uloop_timeout timer;
	enum dump_step step;
	bool dirty, failed, repair, strict, hold;
	int rcvbuf;
	const char *last_failure;
	int last_errno;
	enum dump_step failed_step;
	time_t last_write;
	uint64_t previews, blocked, guard_blocked, attempts, acks, errors, verified, missing, unknown;
	uint64_t writes_lan, writes_route, writes_proxy, restored_after_write, transient, waits, expired_waiting_lan;
	struct pending_write pending;
	unsigned count;
	struct relay_row rows[PRIME_CAPACITY];
	struct audit_log log;
	uint64_t unfiltered, scans, failures, checks, gaps, needed, restored;
	uint64_t missing_lan, missing_route, missing_proxy;
};

/* UNKNOWN paths may still be observed, but never authorize new writes. */
static inline bool prime_path_allows_repair(const struct prime_observer *obs)
{
	return obs->wan > 0 && (!obs->automatic || prime_policy(obs->reason)->state == PRIME_OK);
}

static inline bool relay_tracked(const struct relay_audit *a, const struct prime_entry *e, time_t now)
{
	return a->wan && prime_client_on_path(e, &a->gateway, now);
}

/* A gap describes evidence. Permission to write is separate: an audit may
 * report a real gap while writes are paused or configured for preview. */
static inline bool relay_fresh(const struct relay_audit *a, const struct prime_entry *e, time_t now)
{
	return !a->failed && relay_tracked(a, e, now) && relay_current(&e->relay, now);
}

static inline const char *relay_mode_veto(const struct relay_audit *a)
{
	if (!a || !a->repair)
		return "disabled";
	if (!a->wan || a->hold)
		return "path_on_hold";
	if (a->failed)
		return "snapshot_failed";
	return NULL;
}

static inline const char *relay_write_veto(const struct relay_audit *a)
{
	const char *reason = relay_mode_veto(a);

	if (reason)
		return reason;
	if (a->dirty)
		return "snapshot_changed";
	if (a->pending.id)
		return "write_pending";
	return NULL;
}

static inline const char *ndp_dump_step_name(enum dump_step step)
{
	switch (step) {
	case LAN_DUMP: return "lan_neighbor";
	case ROUTE_DUMP: return "route_128";
	case PROXY_DUMP: return "wan_proxy";
	}
	return "unknown";
}

extern struct netevent_handler ndp_netevent_handler;
void ndp_update_master(struct interface *iface, int old_master, bool enabled);
bool ndp_is_master_dev(int ifindex);
void ndp_resolution_finished(struct interface *lan, struct in6_addr *addr, bool failed);
void ndp_handle_solicit(void *addr, void *data, size_t len, struct interface *iface, void *dest);
void relay_record_step(struct relay_audit *a, struct prime_entry *e, struct relay_event *ev);

void prime_reset_lan(struct prime_observer *obs, enum ndp_reset_reason reason);
void prime_reset_master(int index, const struct interface *remaining);
bool prime_on_master(const struct interface *master, const struct in6_addr *target);
bool prime_eligible(const struct in6_addr *addr);
int prime_probe_open(struct prime_observer *obs);
bool prime_send_echo(struct prime_observer *obs, int index, const uint8_t *mac,
		     const struct in6_addr *source, const struct in6_addr *gateway, uint8_t *token);
void prime_upstream_start(struct prime_observer *obs);
void prime_upstream_refresh(struct prime_observer *obs);
void prime_upstream_tick(struct prime_observer *obs, time_t now);
bool prime_upstream_reply(struct prime_observer *obs, time_t now, int index,
			  const uint8_t *mac, const uint8_t *p, size_t len);
