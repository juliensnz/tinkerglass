// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef LINK_NET_H
#define LINK_NET_H

/*
 * core.link over the network: a TCP listener on the Network mod's address, for paired phones. The
 * wire format is in contract/tinkerglass-control.proto, the design in docs/architecture.md.
 *
 * The listener knows nothing of the protocol: for each phone it calls `serve` with one end of a
 * socket pair that carries the plain frames, on a thread of the connection's own; `serve` returns
 * once that end closes.
 */
typedef struct net_server {
    void (*serve)(int slot, int fd, const char *phone);
    void (*log)(char level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
} net_server;

void net_start(const net_server *s);
/* Sends what the servers have already written, then closes every connection; waits at most 1 s. */
void net_stop(void);

#endif
