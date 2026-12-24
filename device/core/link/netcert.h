// SPDX-License-Identifier: AGPL-3.0-or-later
/* The goggles' own TLS identity for phones: a self-signed P-256 certificate, made once and kept in data
 * (contract/device.json, $link_net). Phones pin its SHA-256 when they pair, so its fields and dates matter to
 * nobody: it never expires and names no address. */
#ifndef LINK_NETCERT_H
#define LINK_NETCERT_H

#include <openssl/ssl.h>
#include <stdint.h>

typedef struct netcert {
    X509 *cert;
    EVP_PKEY *key;
    uint8_t hash[32];                    /* SHA-256 of the certificate */
} netcert;

/* Loads it, or makes and stores a new one. 0, or -1 when neither works. */
int netcert_load(netcert *c);
/* SHA-256 of a certificate in DER. 0, or -1. */
int netcert_hash(X509 *cert, uint8_t out[32]);
/* Whether its key is on P-256. */
int netcert_p256(X509 *cert);

#endif
