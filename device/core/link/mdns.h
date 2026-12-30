// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * A Bonjour responder (RFC 6762 and 6763) for the one service core.link has on the network, so that a
 * phone finds the goggles whatever address they got. What it says is a hint that anyone on the network
 * can read or forge: the handshake of net.c is what tells the goggles apart.
 *
 * The network thread owns the socket and the timers.
 */
#ifndef LINK_MDNS_H
#define LINK_MDNS_H

#include <netinet/in.h>

typedef void (*mdns_log)(char level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* Announce the service at addr, an address of this machine, on that address's interface only. A failure is
 * logged, once until a start works again. */
void mdns_start(struct in_addr addr, int port, mdns_log log);
int mdns_wait_ms(int max);               /* -1 while off */
void mdns_run(void);
void mdns_stop(void);                    /* says goodbye */

#endif
