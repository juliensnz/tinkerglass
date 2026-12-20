// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * core.link on the network: paired phones reach the control link through a WebSocket over mutual TLS on
 * the Network mod's address (docs/architecture.md, "Phones"). It knows nothing of the protocol: for each
 * phone it calls `serve` with one end of a socket pair that carries the frames, in a thread of the
 * connection's own, and relays each frame as one binary WebSocket message.
 */
#ifndef LINK_NET_H
#define LINK_NET_H

typedef struct net_server {
    void (*serve)(int slot, int fd, const char *phone);
    void (*log)(char level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
} net_server;

void net_start(const net_server *s);
/* Ends every connection and the listener; waits at most 1 s. */
void net_stop(void);

#endif
