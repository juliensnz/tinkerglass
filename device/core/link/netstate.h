// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * The link the Network mod has up now, from its state file (tinkerglass-mod-network's README). Used by core.link,
 * which listens on its address, and by the console, which says how a phone gets onto it.
 */
#ifndef LINK_NETSTATE_H
#define LINK_NETSTATE_H

#include <netinet/in.h>

typedef struct net_link {
    int hotspot;                         /* the goggles host it; else they joined someone's */
    char ssid[64];                       /* at most 32 bytes */
    char address[INET_ADDRSTRLEN];
    struct in_addr addr;
} net_link;

/* 1 while a link is up; 0, with *out zeroed, when none is, or when the file's holder is gone. */
int net_link_read(net_link *out);

#endif
