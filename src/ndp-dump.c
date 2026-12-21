/* SPDX-License-Identifier: GPL-2.0-only */
#include <arpa/inet.h>
#include <stdio.h>
#include "ndp-internal.h"

static const char *const decisions[] = { "none", "wait_lan", "blocked", "would_create", "create", "deferred" };
static const char *const results[] = { "none", "pending", "verified", "error", "missing", "unknown", "skipped" };
_Static_assert(ARRAY_SIZE(results) == RESULT_SKIPPED + 1, "repair result names");
_Static_assert(ARRAY_SIZE(decisions) == REPAIR_DEFER + 1, "repair decision names");

static void dump_parts(struct blob_buf *buf, const char *key, unsigned bits)
{
	void *array = blobmsg_open_array(buf, key);

	if (bits & RELAY_LAN)
		blobmsg_add_string(buf, NULL, "lan_neighbor");
	if (bits & RELAY_ROUTE)
		blobmsg_add_string(buf, NULL, "route_128");
	if (bits & RELAY_PROXY)
		blobmsg_add_string(buf, NULL, "wan_proxy");
	blobmsg_close_array(buf, array);
}

static bool fresh(const struct relay_audit *a, const struct prime_entry *e, time_t now)
{
	return !a->failed && relay_tracked(a, e, now) && relay_current(&e->relay, now);
}

static void relay_dump_entry(const struct relay_audit *a, const struct prime_entry *e,
		      struct blob_buf *buf, time_t now)
{
	const struct relay_state *s = &e->relay;
	bool known = fresh(a, e, now);
	bool needed = known && relay_needed(s, now);

	blobmsg_add_string(buf, "integrity", !prime_active(e, now) ? "inactive" :
			   !known ? "unknown" : !s->missing ? "complete" :
			   needed ? "repair_needed" : "incomplete");
	blobmsg_add_u8(buf, "repair_needed", needed);
	if (!known)
		return;
	blobmsg_add_u32(buf, "checked_age_s", now - s->sampled);
	blobmsg_add_u8(buf, "lan_neighbor_ok", !(s->missing & RELAY_LAN));
	blobmsg_add_u8(buf, "route_128_ok", !(s->missing & RELAY_ROUTE));
	blobmsg_add_u8(buf, "wan_proxy_ok", !(s->missing & RELAY_PROXY));
	dump_parts(buf, "missing", s->missing);
	if (s->missing)
		blobmsg_add_u32(buf, "gap_age_s", now - s->since);
}

static void relay_dump(const struct relay_audit *a, struct blob_buf *buf, enum ndp_view view, time_t now)
{
	switch (view) {
	case NDP_NEIGHBORS:
		return;
	case NDP_STATUS: {
		unsigned complete = 0, incomplete = 0, unknown = 0, needed = 0;

		for (unsigned i = 0; i < a->cache->count; i++) {
			const struct prime_entry *e = &a->cache->entries[i];

			if (!prime_active(e, now))
				continue;
			if (!fresh(a, e, now))
				unknown++;
			else if (e->relay.missing) {
				incomplete++;
				needed += relay_needed(&e->relay, now);
			} else {
				complete++;
			}
		}
		blobmsg_add_string(buf, "integrity_mode", !a->wan ? "paused" : a->repair && !a->hold ? "repair" : "monitor");
		blobmsg_add_u8(buf, "repair_pending", a->pending.id != 0);
		blobmsg_add_u32(buf, "relay_complete", complete);
		blobmsg_add_u32(buf, "relay_incomplete", incomplete);
		blobmsg_add_u32(buf, "relay_unknown", unknown);
		blobmsg_add_u32(buf, "repair_needed", needed);
		break;
	}
	case NDP_STATS:
		blobmsg_add_u8(buf, "relay_strict_dump", a->strict);
		blobmsg_add_u64(buf, "relay_unfiltered_dumps", a->unfiltered);
		blobmsg_add_u32(buf, "relay_rcvbuf", a->rcvbuf > 0 ? a->rcvbuf : 0);
		blobmsg_add_u64(buf, "relay_scans", a->scans);
		blobmsg_add_u64(buf, "relay_scan_errors", a->failures);
		if (a->last_failure) {
			blobmsg_add_string(buf, "relay_last_failure", a->last_failure);
			blobmsg_add_string(buf, "relay_last_failure_step", ndp_dump_step_name(a->failed_step));
			blobmsg_add_u32(buf, "relay_last_errno", a->last_errno);
		}
		blobmsg_add_u64(buf, "relay_checks", a->checks);
		blobmsg_add_u64(buf, "relay_gaps", a->gaps);
		blobmsg_add_u64(buf, "relay_missing_neighbor", a->missing_lan);
		blobmsg_add_u64(buf, "relay_missing_route", a->missing_route);
		blobmsg_add_u64(buf, "relay_missing_proxy", a->missing_proxy);
		blobmsg_add_u64(buf, "relay_repair_needed", a->needed);
		blobmsg_add_u64(buf, "relay_restored", a->restored);
		blobmsg_add_u64(buf, "repair_wait_lan", a->waits);
		blobmsg_add_u64(buf, "expired_waiting_lan", a->expired_waiting_lan);
		blobmsg_add_u64(buf, "repair_restored_before_candidate", a->transient);
		blobmsg_add_u64(buf, "repair_previews", a->previews);
		blobmsg_add_u64(buf, "repair_blocked", a->blocked + a->guard_blocked);
		blobmsg_add_u64(buf, "repair_plan_blocked", a->blocked);
		blobmsg_add_u64(buf, "repair_guard_blocked", a->guard_blocked);
		blobmsg_add_u64(buf, "repair_attempts", a->attempts);
		blobmsg_add_u64(buf, "repair_writes_lan", a->writes_lan);
		blobmsg_add_u64(buf, "repair_writes_route", a->writes_route);
		blobmsg_add_u64(buf, "repair_writes_proxy", a->writes_proxy);
		blobmsg_add_u64(buf, "repair_acks", a->acks);
		blobmsg_add_u64(buf, "repair_errors", a->errors);
		blobmsg_add_u64(buf, "repair_verified", a->verified);
		blobmsg_add_u64(buf, "repair_missing", a->missing);
		blobmsg_add_u64(buf, "repair_unknown", a->unknown);
		blobmsg_add_u64(buf, "repair_restored_after_write", a->restored_after_write);
		break;
	case NDP_RELAY_EVENTS: {
		static const char *const names[] = {
			"repair_step", "gap", "repair_needed", "restored", "changed", "expired_waiting_lan"
		};
		_Static_assert(ARRAY_SIZE(names) == RELAY_EXPIRED_WAITING_LAN + 1, "relay event names");
		blobmsg_add_u64(buf, "total", a->log.total);
		void *array = blobmsg_open_array(buf, "events");
		uint64_t first = a->log.total > RELAY_HISTORY ? a->log.total - RELAY_HISTORY : 0;

		for (uint64_t i = first; i < a->log.total; i++) {
			const struct relay_event *ev = &a->log.history[i % RELAY_HISTORY];
			char ip[INET6_ADDRSTRLEN];
			void *item = blobmsg_open_table(buf, NULL);

			blobmsg_add_u64(buf, "id", i + 1);
			blobmsg_add_u32(buf, "age_s", now - ev->when);
			blobmsg_add_string(buf, "address", inet_ntop(AF_INET6, &ev->addr, ip, sizeof(ip)));
			blobmsg_add_string(buf, "event", names[ev->kind]);
			blobmsg_add_string(buf, "decision", decisions[ev->decision]);
			blobmsg_add_string(buf, "result", results[ev->result]);
			dump_parts(buf, "planned_action", ev->part);
			dump_parts(buf, "action", ev->decision == REPAIR_APPLY &&
				   ev->result != RESULT_SKIPPED ? ev->part : 0);
			if (ev->reason)
				blobmsg_add_string(buf, "reason", ev->reason);
			if (ev->error)
				blobmsg_add_u32(buf, "error_code", -ev->error);
			dump_parts(buf, "missing", ev->missing);
			dump_parts(buf, "previous_missing", ev->previous);
			blobmsg_close_table(buf, item);
		}
		blobmsg_close_array(buf, array);
	}
	}
}

void ndp_dump_budget(struct blob_buf *buf, const char *name, const struct wan_budget *budget)
{
	void *t = blobmsg_open_table(buf, name);

	blobmsg_add_u64(buf, "admitted", budget->admitted);
	blobmsg_add_u64(buf, "duplicate", budget->duplicate);
	blobmsg_add_u64(buf, "rate_limited", budget->limited);
	blobmsg_add_u64(buf, "probes", budget->probes);
	blobmsg_add_u64(buf, "send_errors", budget->errors);
	blobmsg_close_table(buf, t);
}

void prime_dump(struct interface *iface, struct blob_buf *buf, enum ndp_view view)
{
	struct prime_observer *obs = iface->prime;
	struct prime_cache *c;
	void *table;
	time_t now = odhcpd_time();

	bool status = view == NDP_STATUS;
	bool stats = view == NDP_STATS;
	if (!iface->ndp_prime && !obs && !(iface->lan_ns && (status || stats)))
		return;
	table = blobmsg_open_table(buf, iface->name);
	if (iface->lan_ns && status) {
		blobmsg_add_u8(buf, "packet_type_filter", iface->ndp_packet_filter);
		blobmsg_add_u32(buf, "lan_ns_rate", LAN_NS_RATE);
		blobmsg_add_u32(buf, "lan_ns_burst", LAN_NS_BURST);
		blobmsg_add_u32(buf, "lan_ns_dedup_ms", LAN_NS_MS);
	}
	if (iface->lan_ns && stats) {
		blobmsg_add_u64(buf, "lan_ns_invalid", iface->lan_ns->invalid);
		ndp_dump_budget(buf, "lan_ns_budget", &iface->lan_ns->budget);
		ndp_dump_budget(buf, "dad_budget", &iface->dad_limit.budget);
	}
	blobmsg_add_u8(buf, "running", obs != NULL);
	if (!obs)
		goto out;
	c = &obs->cache;
	if (status)
		blobmsg_add_u32(buf, "flight_timeout_ms", NDP_FLIGHT_MS);
	if (status || stats)
		blobmsg_add_u32(buf, "flight_capacity", NDP_FLIGHT_MAX);
	if (stats) {
		const struct ndp_flights *f = &obs->flights;
		blobmsg_add_u32(buf, "flight_active", ndp_flight_active(f, ndp_flight_ms()));
		blobmsg_add_u32(buf, "flight_high_watermark", f->high_watermark);
		blobmsg_add_u64(buf, "flight_started", f->started);
		blobmsg_add_u64(buf, "flight_merged", f->merged);
		blobmsg_add_u64(buf, "flight_evidence", f->evidence);
		blobmsg_add_u64(buf, "flight_expired", f->expired);
		blobmsg_add_u64(buf, "flight_full", f->full);
		blobmsg_add_u64(buf, "flight_uncertain", f->uncertain);
		blobmsg_add_u64(buf, "flight_retries", f->retries);
		const struct ndp_reset_stats *r = &iface->flight_resets;
		uint64_t total = 0;
		for (unsigned i = 0; i < NDP_RESET_COUNT; i++)
			total += r->by_reason[i];
		blobmsg_add_u64(buf, "flight_resets", total);
		blobmsg_add_u64(buf, "flight_reset_prefix", r->by_reason[NDP_RESET_PREFIX]);
		blobmsg_add_u64(buf, "flight_reset_interface", r->by_reason[NDP_RESET_INTERFACE]);
		blobmsg_add_u64(buf, "flight_reset_socket", r->by_reason[NDP_RESET_SOCKET]);
		blobmsg_add_u64(buf, "flight_reset_netlink", r->by_reason[NDP_RESET_NETLINK]);
		blobmsg_add_u64(buf, "flight_reset_config", r->by_reason[NDP_RESET_CONFIG]);
		blobmsg_add_u64(buf, "flight_reset_entries", r->entries);
	}
	blobmsg_add_string(buf, "device", iface->ifname);
	bool verify = obs->probe.fd >= 0 && (!obs->automatic || obs->wan);
	blobmsg_add_string(buf, "mode", verify ? "verify" : obs->automatic ? "discover" : "observe");
	blobmsg_add_u8(buf, "gateway_auto", obs->automatic);
	if (obs->automatic) {
		const struct prime_policy *policy = prime_policy(obs->reason);
		blobmsg_add_string(buf, "discovery", policy->name);
		blobmsg_add_string(buf, "discovery_state", prime_state_name(policy->state));
		blobmsg_add_u8(buf, "bootstrap_enabled", obs->bootstrap);
		blobmsg_add_u64(buf, "bootstrap_probes", obs->bootstrap_probes);
		blobmsg_add_u64(buf, "bootstrap_failures", obs->bootstrap_failures);
		blobmsg_add_u32(buf, "discovery_scan_streak", obs->scan_streak);
		blobmsg_add_u64(buf, "discovery_scan_errors", obs->scan_errors);
		blobmsg_add_u64(buf, "discovery_unfiltered_dumps", obs->unfiltered);
	}
	if (obs->automatic && obs->wan) {
		static const char *const origins[] = { "configured", "neighbor", "cached", "probed" };
		blobmsg_add_string(buf, "gateway_source", origins[obs->verified_path.origin]);
		blobmsg_add_u32(buf, "gateway_check_age_s", now - obs->checked_at);
	}
	blobmsg_add_u8(buf, "repair_enabled", verify && obs->audit && obs->repair &&
		       (!obs->automatic || prime_policy(obs->reason)->state == PRIME_OK));
	blobmsg_add_u32(buf, "entries", c->count);
	if (obs->audit)
		relay_dump(obs->audit, buf, view, now);
	switch (view) {
	case NDP_RELAY_EVENTS:
		break;
	case NDP_STATS:
		blobmsg_add_u64(buf, "discovered", c->discovered);
		blobmsg_add_u64(buf, "expired", c->expired);
		blobmsg_add_u64(buf, "capacity_drops", c->full);
		blobmsg_add_u64(buf, "conflicts", c->conflicts);
		blobmsg_add_u64(buf, "neighbor_lost", c->lost);
		blobmsg_add_u64(buf, "neighbor_learned", c->learned);
		blobmsg_add_u64(buf, "dad", c->dad);
		blobmsg_add_u64(buf, "source_packets", c->sources);
		blobmsg_add_u64(buf, "source_drops", obs->drops);
		blobmsg_add_u64(buf, "lan_probes", obs->lan_probes);
		blobmsg_add_u64(buf, "lan_replies", obs->lan_replies);
		blobmsg_add_u64(buf, "lan_timeouts", obs->lan_timeouts);
		blobmsg_add_u64(buf, "gateway_probes", obs->gateway_probes);
		blobmsg_add_u64(buf, "gateway_replies", obs->gateway_replies);
		blobmsg_add_u64(buf, "gateway_timeouts", obs->gateway_timeouts);
		blobmsg_add_u64(buf, "gateway_skipped", obs->gateway_skipped);
		blobmsg_add_u64(buf, "send_errors", obs->send_errors);
		blobmsg_add_u64(buf, "probe_drops", obs->probe_drops);
		break;
	case NDP_NEIGHBORS: {
		void *array = blobmsg_open_array(buf, "neighbors");

		for (unsigned int i = 0; i < c->count; i++) {
			struct prime_entry *e = &c->entries[i];
			char ip[INET6_ADDRSTRLEN], mac[18];
			void *item = blobmsg_open_table(buf, NULL);

			inet_ntop(AF_INET6, &e->addr, ip, sizeof(ip));
			snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
				 e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4], e->mac[5]);
			blobmsg_add_string(buf, "address", ip);
			blobmsg_add_string(buf, "mac", mac);
			blobmsg_add_string(buf, "state", e->conflict ? "conflict" :
					   e->neighbor ? "neighbor" : "observed");
			blobmsg_add_u8(buf, "dad_seen", !!(e->evidence & (1U << PRIME_DAD)));
			blobmsg_add_u8(buf, "source_seen", !!(e->evidence & (1U << PRIME_SOURCE)));
			blobmsg_add_u32(buf, "age_s", now - e->first);
			blobmsg_add_u32(buf, "idle_s", now - e->last_observation);
			blobmsg_add_u8(buf, "client_active", prime_active(e, now));
			blobmsg_add_u8(buf, "prefix_suspended", !!e->prefix_deadline);
			if (e->last_verified)
				blobmsg_add_u32(buf, "last_verified_age_s", now - e->last_verified);
			if (prime_has_client(e))
				blobmsg_add_u32(buf, "client_idle_s", now - e->last_client_activity);
			if (e->evidence & (1U << PRIME_DAD))
				blobmsg_add_u32(buf, "dad_idle_s", now - e->last_dad);
			if (e->evidence & (1U << PRIME_NEIGHBOR))
				blobmsg_add_u32(buf, "neighbor_idle_s", now - e->last_neighbor_update);
			if (verify) {
				static const char *const stages[] = {
					"idle", "wait_na", "send_echo", "wait_echo", "verified"
				};
				struct verification *v = &e->check;
				bool active = prime_active(e, now);

				blobmsg_add_string(buf, "verification", active ? stages[v->stage] : "inactive");
				blobmsg_add_u8(buf, "lan_confirmed", active && v->lan_at);
				blobmsg_add_u8(buf, "gateway_confirmed", active && v->stage == VERIFIED);
				if (v->lan_at)
					blobmsg_add_u32(buf, "lan_reply_age_s", now - v->lan_at);
				if (v->gateway_at)
					blobmsg_add_u32(buf, "gateway_reply_age_s", now - v->gateway_at);
			}
			if (obs->audit)
				relay_dump_entry(obs->audit, e, buf, now);
			blobmsg_close_table(buf, item);
		}
		blobmsg_close_array(buf, array);
		break;
	}
	case NDP_STATUS: {
		unsigned int lan = 0, gateway = 0;
		unsigned int neighbors = 0, active = 0, only = 0, lost = 0, conflicts = 0;

		for (unsigned int i = 0; i < c->count; i++) {
			const struct prime_entry *e = &c->entries[i];
			bool recent = prime_active(e, now);

			neighbors += e->neighbor;
			active += recent;
			lan += recent && e->check.lan_at;
			gateway += recent && e->check.stage == VERIFIED;
			only += e->neighbor && !recent;
			lost += !e->neighbor && !e->conflict && (e->evidence & (1U << PRIME_NEIGHBOR));
			conflicts += e->conflict;
		}
		if (verify || obs->automatic)
			blobmsg_add_u8(buf, "nexthop_ready", obs->wan != 0);
		if (verify) {
			char addr[INET6_ADDRSTRLEN];

			blobmsg_add_string(buf, "nexthop", inet_ntop(AF_INET6, &obs->hop, addr, sizeof(addr)));
			blobmsg_add_string(buf, "gateway", inet_ntop(AF_INET6, &obs->gateway, addr, sizeof(addr)));
			blobmsg_add_u32(buf, "lan_confirmed", lan);
			blobmsg_add_u32(buf, "gateway_confirmed", gateway);
			blobmsg_add_u32(buf, "recheck_s", VERIFY_INTERVAL);
		}
		blobmsg_add_u32(buf, "kernel_neighbors", neighbors);
		blobmsg_add_u32(buf, "client_active", active);
		blobmsg_add_u32(buf, "neighbor_only", only);
		blobmsg_add_u32(buf, "neighbor_lost", lost);
		blobmsg_add_u32(buf, "conflicts", conflicts);
		blobmsg_add_u32(buf, "capacity", PRIME_CAPACITY);
		blobmsg_add_u32(buf, "idle_timeout_s", PRIME_CACHE_IDLE);
		blobmsg_add_u32(buf, "client_timeout_s", PRIME_CLIENT_IDLE);
	}
	}
out:
	blobmsg_close_table(buf, table);
}
