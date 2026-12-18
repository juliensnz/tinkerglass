// SPDX-License-Identifier: AGPL-3.0-or-later
#include "pake.h"

#include <string.h>

#include "crypto.h"
#include "tgc.h"

/* ---- numbers modulo 2^255 - 19, as 16 limbs of 16 bits; no branch or index depends on a value -------- */

typedef int64_t fe[16];

static void carry(fe a) {
    for (int i = 0; i < 16; i++) {
        int64_t c = a[i] >> 16;
        a[i] -= c * 65536;
        if (i < 15) a[i + 1] += c;
        else a[0] += 38 * c;
    }
}

static void add(fe o, const fe a, const fe b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
static void sub(fe o, const fe a, const fe b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }

static void mul(fe o, const fe a, const fe b) {
    int64_t t[31] = {0};
    for (int i = 0; i < 16; i++) for (int j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    memcpy(o, t, sizeof(fe));
    carry(o);
    carry(o);
}

/* swaps a and b when bit is 1 */
static void swap(fe a, fe b, int bit) {
    int64_t mask = -(int64_t)bit;
    for (int i = 0; i < 16; i++) {
        int64_t t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

static void from_bytes(fe o, const uint8_t b[32]) {
    for (int i = 0; i < 16; i++) o[i] = b[2 * i] | (int64_t)b[2 * i + 1] << 8;
    o[15] &= 0x7fff;
}

/* the one form below the modulus */
static void to_bytes(uint8_t b[32], const fe a) {
    fe t, m;
    memcpy(t, a, sizeof t);
    for (int i = 0; i < 3; i++) carry(t);
    for (int k = 0; k < 2; k++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 16; i++) {
            m[i] = t[i] - (i < 15 ? 0xffff : 0x7fff) - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        int below = (int)((m[15] >> 16) & 1);
        m[15] &= 0xffff;
        swap(t, m, 1 - below);
    }
    for (int i = 0; i < 16; i++) {
        b[2 * i] = (uint8_t)t[i];
        b[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

/* a^(2^top - 1 - the bits of `clear`), top <= 255: the exponents below are all ones but for a few low bits */
static void power(fe o, const fe a, int top, uint32_t clear) {
    fe r = {1}, x;
    memcpy(x, a, sizeof x);
    for (int i = top - 1; i >= 0; i--) {
        mul(r, r, r);
        if (i >= 32 || !(clear >> i & 1)) mul(r, r, x);
    }
    memcpy(o, r, sizeof(fe));
}

static void invert(fe o, const fe a) { power(o, a, 255, 20); }       /* p - 2 = 2^255 - 1 - 20 */

int link_x25519(const uint8_t scalar[32], const uint8_t point[32], uint8_t out[32]) {
    static const fe a24 = {0xdb41, 1};   /* 121665 */
    uint8_t s[32], any = 0;
    fe x, a = {1}, b, c = {0}, d = {1}, e, f;
    memcpy(s, scalar, 32);
    s[0] &= 248;
    s[31] = (uint8_t)((s[31] & 127) | 64);
    from_bytes(x, point);
    memcpy(b, x, sizeof b);
    for (int i = 254; i >= 0; i--) {     /* (a:c) and (b:d): the Montgomery ladder of RFC 7748 */
        int bit = s[i >> 3] >> (i & 7) & 1;
        swap(a, b, bit);
        swap(c, d, bit);
        add(e, a, c);
        sub(a, a, c);
        add(c, b, d);
        sub(b, b, d);
        mul(d, e, e);
        mul(f, a, a);
        mul(a, c, a);
        mul(c, b, e);
        add(e, a, c);
        sub(a, a, c);
        mul(b, a, a);
        sub(c, d, f);
        mul(a, c, a24);
        add(a, a, d);
        mul(c, c, a);
        mul(a, d, f);
        mul(d, b, x);
        mul(b, e, e);
        swap(a, b, bit);
        swap(c, d, bit);
    }
    invert(c, c);
    mul(a, a, c);
    to_bytes(out, a);
    memset(s, 0, sizeof s);
    for (int i = 0; i < 32; i++) any |= out[i];
    return any ? 0 : -1;
}

/* Elligator 2 (RFC 9380, 6.7.1) for curve25519, the u coordinate only: any number to a point. */
void link_pake_map(const uint8_t u[32], uint8_t point[32]) {
    static const fe one = {1}, j = {0x6d06, 7}, zero = {0};              /* J = 486662 */
    uint8_t chi[32];
    fe t, x, y, other;
    from_bytes(t, u);
    mul(t, t, t);
    add(t, t, t);
    add(t, t, one);
    invert(t, t);
    mul(x, t, j);
    sub(x, zero, x);                     /* x = -J / (1 + 2 u^2) */
    sub(other, zero, x);
    sub(other, other, j);                /* the other candidate, -x - J */
    add(y, x, j);
    mul(y, y, x);
    add(y, y, one);
    mul(y, y, x);                        /* x^3 + J x^2 + x */
    power(y, y, 254, 9);                 /* to (p - 1) / 2 = 2^254 - 1 - 9: 1 for a square, else -1 */
    to_bytes(chi, y);
    swap(x, other, chi[1] & 1);          /* -1 is ec ff .. 7f */
    carry(x);
    to_bytes(point, x);
}

/* ---- CPace ----------------------------------------------------------------------------------- */

/* with its length in front; all are shorter than 128 bytes */
static void put(tgc_sha256 *h, const void *data, size_t n) {
    uint8_t len = (uint8_t)n;
    tgc_sha256_update(h, &len, 1);
    if (n) tgc_sha256_update(h, data, n);
}

void link_pake_generator(const char *code, const uint8_t *sid, size_t sidlen, uint8_t point[32]) {
    static const uint8_t pad[64];
    size_t n = strlen(code), head = 1 + n + 1 + 8 + 1;                   /* the code fills the first block alone */
    uint8_t u[32];
    tgc_sha256 h;
    tgc_sha256_init(&h);
    put(&h, "CPace255", 8);
    put(&h, code, n);
    put(&h, pad, head < 64 ? 64 - head : 0);
    put(&h, "tinkerglass", 11);
    put(&h, sid, sidlen);
    tgc_sha256_final(&h, u);
    link_pake_map(u, point);
}

int link_pake_start(const char *code, const uint8_t *sid, size_t sidlen, uint8_t secret[32], uint8_t share[PAKE_SHARE]) {
    uint8_t g[32];
    if (link_random(secret, 32) < 0) return -1;
    link_pake_generator(code, sid, sidlen, g);
    return link_x25519(secret, g, share);
}

int link_pake_finish(const uint8_t secret[32], const uint8_t theirs[PAKE_SHARE], const uint8_t *sid, size_t sidlen,
                     const uint8_t phone[PAKE_SHARE], const uint8_t goggles[PAKE_SHARE], uint8_t key[PAKE_KEY]) {
    uint8_t k[32];
    if (link_x25519(secret, theirs, k) < 0) return -1;
    tgc_sha256 h;
    tgc_sha256_init(&h);
    put(&h, "CPace255_ISK", 12);
    put(&h, sid, sidlen);
    put(&h, k, sizeof k);
    put(&h, phone, PAKE_SHARE);
    put(&h, "", 0);
    put(&h, goggles, PAKE_SHARE);
    put(&h, "", 0);
    tgc_sha256_final(&h, key);
    memset(k, 0, sizeof k);
    return 0;
}
