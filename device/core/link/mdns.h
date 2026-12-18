// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * A Bonjour responder (RFC 6762 and 6763) for the one service core.link has on the network, so that a
 * phone finds the goggles whatever address they got. What it says is a hint that anyone on the network
 * can read or forge: the handshake of net.c is what tells the goggles apart.
 *
 * It runs on its caller's thread: poll mdns_fd for input for at most mdns_wait_ms, then call mdns_run.
 */
#ifndef LINK_MDNS_H
#define LINK_MDNS_H

#include <netinet/in.h>

typedef void (*mdns_log)(char level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* Announce the service at addr, an address of this machine, on that address's interface only. A failure is
 * logged, once until a start works again. */
void mdns_start(struct in_addr addr, mdns_log log);
int mdns_fd(void);                       /* -1 while it is off */
int mdns_wait_ms(int max);               /* until it has something to send */
void mdns_run(void);
void mdns_stop(void);                    /* says goodbye */

#endif
