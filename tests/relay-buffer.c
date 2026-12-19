/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <unistd.h>
#include "../src/relay-buffer.h"

static int read_size(int fd, int option)
{
	int value;
	socklen_t length = sizeof(value);
	assert(getsockopt(fd, SOL_SOCKET, option, &value, &length) == 0);
	return value;
}

int main(void)
{
	int pair[2];
	assert(ndp_send_request(true, NDP_SNDBUF_KIB) == 0);
	assert(ndp_send_request(false, 0) == 0);
	assert(ndp_send_request(false, NDP_SNDBUF_KIB) == 1048576);
	assert(ndp_send_request(false, 4096) == 4194304);
	assert(relay_buffer(-1, SO_SNDBUF, 8192) == -1);
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	int other = read_size(pair[1], SO_SNDBUF);
	int rx = read_size(pair[0], SO_RCVBUF);
	int tx = relay_buffer(pair[0], SO_SNDBUF, 8192);
	assert(tx > 0 && tx == read_size(pair[0], SO_SNDBUF));
	assert(rx == read_size(pair[0], SO_RCVBUF));
	assert(other == read_size(pair[1], SO_SNDBUF));
	rx = relay_buffer(pair[0], SO_RCVBUF, 16384);
	assert(rx > 0 && rx == read_size(pair[0], SO_RCVBUF));
	assert(tx == read_size(pair[0], SO_SNDBUF));
	close(pair[0]);
	close(pair[1]);
	return 0;
}
