// SPDX-License-Identifier: AGPL-3.0-or-later
/* The goggles' own TLS identity for phones: a self-signed P-256 certificate, made once and kept in data
 * (contract/device.json, $link_net). Phones pin its SHA-256 when they pair, so its fields and dates matter to
 * nobody: it never expires and names no address. */
#ifndef LINK_NETCERT_H
#define LINK_NETCERT_H

#include <stddef.h>
#include <stdint.h>

#define NETCERT_DER_MAX 512

typedef struct netcert {
    uint8_t der[NETCERT_DER_MAX];
    size_t der_len;
    uint8_t key[32];
    uint8_t hash[32];                    /* SHA-256 of der */
} netcert;

/* Loads it, or makes and stores a new one. 0, or -1 (errno) when neither works. */
int netcert_load(netcert *c);

#endif
