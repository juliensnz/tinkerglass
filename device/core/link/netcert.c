// SPDX-License-Identifier: AGPL-3.0-or-later
#include "netcert.h"

#include <bearssl.h>
#include <errno.h>
#include <string.h>

#include "tgc.h"

static const uint8_t OID_ECDSA_SHA256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
static const uint8_t OID_EC_KEY[] = { 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
static const uint8_t OID_P256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
static const uint8_t OID_CN[] = { 0x06, 0x03, 0x55, 0x04, 0x03 };

typedef struct { uint8_t *b; size_t n, cap; int bad; } der;

static void put(der *d, const void *s, size_t n) {
    if (d->bad || d->n + n > d->cap) { d->bad = 1; return; }
    memcpy(d->b + d->n, s, n);
    d->n += n;
}

/* tag, length, content: everything here is shorter than 64 KiB */
static void tlv(der *d, uint8_t tag, const void *v, size_t n) {
    uint8_t h[4] = { tag };
    size_t hn = 2;
    if (n < 0x80) h[1] = (uint8_t)n;
    else if (n < 0x100) { h[1] = 0x81; h[2] = (uint8_t)n; hn = 3; }
    else { h[1] = 0x82; h[2] = (uint8_t)(n >> 8); h[3] = (uint8_t)n; hn = 4; }
    put(d, h, hn);
    put(d, v, n);
}

static void name(der *d, const char *cn) {
    uint8_t atv[64], set[72];
    der a = { atv, 0, sizeof atv, 0 }, s = { set, 0, sizeof set, 0 };
    put(&a, OID_CN, sizeof OID_CN);
    tlv(&a, 0x0c, cn, strlen(cn));       /* UTF8String */
    tlv(&s, 0x30, atv, a.n);
    uint8_t rdn[80];
    der r = { rdn, 0, sizeof rdn, 0 };
    tlv(&r, 0x31, set, s.n);
    tlv(d, 0x30, rdn, r.n);
    d->bad |= a.bad | s.bad | r.bad;
}

static int make(netcert *c) {
    static const char *seed_name;
    br_hmac_drbg_context rng;
    br_prng_seeder seeder = br_prng_seeder_system(&seed_name);
    br_hmac_drbg_init(&rng, &br_sha256_vtable, NULL, 0);
    if (!seeder || !seeder(&rng.vtable)) { errno = EIO; return -1; }
    const br_ec_impl *ec = &br_ec_p256_m31;
    uint8_t kbuf[BR_EC_KBUF_PRIV_MAX_SIZE], pbuf[BR_EC_KBUF_PUB_MAX_SIZE], serial[16];
    br_ec_private_key sk;
    br_ec_public_key pk;
    if (br_ec_keygen(&rng.vtable, ec, &sk, kbuf, BR_EC_secp256r1) != 32 || br_ec_compute_pub(ec, &pk, pbuf, &sk) != 65) {
        errno = EIO;
        return -1;
    }
    br_hmac_drbg_generate(&rng, serial, sizeof serial);
    serial[0] &= 0x7f;                   /* a positive INTEGER */
    serial[0] |= 0x40;

    uint8_t tbs_in[400], tbs[420], alg[16], spki_in[96], spki[110], keyalg[32], bits[70], when[40], times[50];
    der t = { tbs_in, 0, sizeof tbs_in, 0 }, x;
    tlv(&t, 0x02, serial, sizeof serial);
    x = (der){ alg, 0, sizeof alg, 0 };
    tlv(&x, 0x30, OID_ECDSA_SHA256, sizeof OID_ECDSA_SHA256);
    put(&t, alg, x.n);
    size_t alg_n = x.n;
    name(&t, "tinkerglass");
    x = (der){ when, 0, sizeof when, 0 };   /* RFC 5280, 4.1.2.5: 99991231235959Z is "no end" */
    tlv(&x, 0x18, "20000101000000Z", 15);
    tlv(&x, 0x18, "99991231235959Z", 15);
    der tm = { times, 0, sizeof times, 0 };
    tlv(&tm, 0x30, when, x.n);
    put(&t, times, tm.n);
    name(&t, "tinkerglass");
    x = (der){ keyalg, 0, sizeof keyalg, 0 };
    put(&x, OID_EC_KEY, sizeof OID_EC_KEY);
    put(&x, OID_P256, sizeof OID_P256);
    der s = { spki_in, 0, sizeof spki_in, 0 };
    tlv(&s, 0x30, keyalg, x.n);
    bits[0] = 0;
    memcpy(bits + 1, pk.q, pk.qlen);
    tlv(&s, 0x03, bits, 1 + pk.qlen);
    der sp = { spki, 0, sizeof spki, 0 };
    tlv(&sp, 0x30, spki_in, s.n);
    put(&t, spki, sp.n);
    der whole = { tbs, 0, sizeof tbs, 0 };
    tlv(&whole, 0x30, tbs_in, t.n);       /* version 1: no extensions to say anything */

    uint8_t hash[32], sig[80], sigbits[81], body[600];
    br_sha256_context h;
    br_sha256_init(&h);
    br_sha256_update(&h, tbs, whole.n);
    br_sha256_out(&h, hash);
    size_t sn = br_ecdsa_i31_sign_asn1(ec, &br_sha256_vtable, hash, &sk, sig);
    if (!sn) { errno = EIO; return -1; }
    sigbits[0] = 0;
    memcpy(sigbits + 1, sig, sn);
    der b = { body, 0, sizeof body, 0 };
    put(&b, tbs, whole.n);
    put(&b, alg, alg_n);
    tlv(&b, 0x03, sigbits, 1 + sn);
    der out = { c->der, 0, sizeof c->der, 0 };
    tlv(&out, 0x30, body, b.n);
    if (t.bad || x.bad || s.bad || sp.bad || tm.bad || whole.bad || b.bad || out.bad) { errno = EOVERFLOW; return -1; }
    c->der_len = out.n;
    memcpy(c->key, sk.x, 32);
    return 0;
}

int netcert_load(netcert *c) {
    char cp[TGC_PATH_MAX], kp[TGC_PATH_MAX], k[64];
    tgc_join(cp, sizeof cp, TG_PATH_DATA, TG_FILE_LINK_CERT);
    tgc_join(kp, sizeof kp, TG_PATH_DATA, TG_FILE_LINK_KEY);
    memset(c, 0, sizeof *c);
    long n = tgc_read(cp, (char *)c->der, sizeof c->der);
    int have = n > 0 && (size_t)n < sizeof c->der - 1 && tgc_read(kp, k, sizeof k) == 32;
    if (have) {
        c->der_len = (size_t)n;
        memcpy(c->key, k, 32);
    } else {
        /* the key first: a certificate without its key is made again */
        if (make(c) < 0 || tgc_write_atomic(kp, c->key, 32, 0600) < 0 || tgc_write_atomic(cp, c->der, c->der_len, 0644) < 0) return -1;
    }
    br_sha256_context h;
    br_sha256_init(&h);
    br_sha256_update(&h, c->der, c->der_len);
    br_sha256_out(&h, c->hash);
    memset(k, 0, sizeof k);
    return 0;
}
