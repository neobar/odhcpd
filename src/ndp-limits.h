/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

/* Event bursts settle before a fresh snapshot. A timeout is not a
 * contradiction. Bound fast retries and then use normal maintenance. */
#define NDP_SETTLE_MS 350
#define NDP_DUMP_TIMEOUT_MS 2000
#define NDP_RETRY_MS 2000
#define NDP_FAST_RETRIES 2
#define NDP_MAINTENANCE_MS 10000
#define NDP_TICK_MS 1000

/* Probe at most one client per tick. Pair Echo with a recent LAN reply. */
#define VERIFY_INTERVAL 300
#define VERIFY_RETRY 30
#define VERIFY_NA_S 3
#define VERIFY_ECHO_S 5
#define VERIFY_LAN_WINDOW_S 15
#define PRIME_CHALLENGE_S 5
#define PRIME_CHALLENGE_LIMIT 3

/* Client evidence expires before passive neighbor retention. */
#define PRIME_CAPACITY 128
#define PRIME_CACHE_IDLE 480
#define PRIME_CONFLICT_QUIET 30
/* Keep this longer than VERIFY_INTERVAL so a reachable client can renew
 * its activity through the periodic LAN check before it expires. */
#define PRIME_CLIENT_IDLE (2 * VERIFY_INTERVAL)
#define PRIME_PREFIX_GRACE 30
#define PRIME_LEARN_DELAY_S 2

/* Recheck a gap promptly, but never authorize a write from stale evidence. */
#define RELAY_HISTORY 64
#define RELAY_SNAPSHOT_S 20
#define RELAY_REPLY_S 30
#define RELAY_GAP_RECHECK_S 4
#define RELAY_REPLY_RECHECK_S 2

/* Cover a normal three-solicitation round with scheduling slack.
 * 512 slots cover sustained admission plus headroom for bursts. */
#define NDP_FLIGHT_MS 3500U
#define NDP_FLIGHT_MAX 512U

/* Per-device admission. Each class has independent credit and cooldown. */
#define WAN_IN_RATE 128U
#define WAN_IN_BURST 256U
#define WAN_IN_MS 750U
#define WAN_OUT_RATE 8U
#define WAN_OUT_BURST 16U
#define WAN_OUT_MS 3000U
#define DAD_RATE 16U
#define DAD_BURST 32U
#define DAD_MS 750U
#define LAN_NS_RATE 32U
#define LAN_NS_BURST 64U
#define LAN_NS_MS 750U
