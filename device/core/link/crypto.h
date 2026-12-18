// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef LINK_CRYPTO_H
#define LINK_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

void link_hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen, uint8_t out[32]);

/* PBKDF2-HMAC-SHA256, the first 32 bytes */
void link_pbkdf2(const char *password, const uint8_t *salt, size_t saltlen, int rounds, uint8_t out[32]);

void link_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, const uint8_t *in, uint8_t *out, size_t len);
void link_poly1305(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16]);

void link_aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen,
                   const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16]);
int link_aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aadlen,
                  const uint8_t *ct, size_t len, const uint8_t tag[16], uint8_t *pt);

int link_ct_equal(const void *a, const void *b, size_t n);
int link_random(void *buf, size_t n);

#endif
