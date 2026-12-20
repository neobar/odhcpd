/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include "ndp-path.h"

struct prime_scan;
struct nlmsghdr;
const struct prime_path *prime_scan_path(const struct prime_scan *scan);
/* A dump accumulates matching defaults. A notification (routes == NULL)
 * reports PR_ROUTE_CHANGED for a matching single-path route. */
enum prime_reason prime_route_row(const struct prime_path *path, const struct nlmsghdr *h,
				  struct prime_routes *routes);
typedef void (*prime_scan_cb)(void *, const struct prime_path *, enum prime_reason);
struct prime_scan *prime_scan_start(const struct prime_path *input, prime_scan_cb cb, void *arg);
bool prime_scan_strict(const struct prime_scan *scan);
void prime_scan_cancel(struct prime_scan *scan);
