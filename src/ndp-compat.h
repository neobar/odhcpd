/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include <stdbool.h>

/* Kernel filtering is optional. Callers always validate incoming records. */
bool ndp_strict_dump(int fd);
int ndp_packet_types(int fd, bool master);
