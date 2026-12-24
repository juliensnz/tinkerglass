// SPDX-License-Identifier: AGPL-3.0-or-later
#include "netcert.h"

#include <openssl/ec.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <string.h>

#include "tgc.h"

#define DER_MAX 1024

int netcert_hash(X509 *cert, uint8_t out[32]) {
    unsigned n = 0;
    return X509_digest(cert, EVP_sha256(), out, &n) == 1 && n == 32 ? 0 : -1;
}

int netcert_p256(X509 *cert) {
    EVP_PKEY *k = X509_get0_pubkey(cert);
    const EC_KEY *ec = k ? EVP_PKEY_get0_EC_KEY(k) : NULL;
    return ec && EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)) == NID_X9_62_prime256v1;
}

static EVP_PKEY *new_key(void) {
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EVP_PKEY *k = EVP_PKEY_new();
    if (ec && k && EC_KEY_generate_key(ec) == 1 && EVP_PKEY_assign_EC_KEY(k, ec) == 1) return k;
    EC_KEY_free(ec);
    EVP_PKEY_free(k);
    return NULL;
}

static X509 *new_cert(EVP_PKEY *key) {
    uint8_t serial[16];
    X509 *x = X509_new();
    BIGNUM *bn = NULL;
    X509_NAME *name;
    RAND_bytes(serial, sizeof serial);
    serial[0] = (serial[0] & 0x7f) | 0x40;   /* positive, and as long as it looks */
    int ok = x && X509_set_version(x, 2) == 1 && (bn = BN_bin2bn(serial, sizeof serial, NULL)) &&
             BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x)) && (name = X509_get_subject_name(x)) &&
             X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, (const uint8_t *)"tinkerglass", -1, -1, 0) == 1 &&
             X509_set_issuer_name(x, name) == 1 &&
             /* RFC 5280, 4.1.2.5: 99991231235959Z is "no end" */
             ASN1_TIME_set_string(X509_getm_notBefore(x), "20000101000000Z") == 1 &&
             ASN1_TIME_set_string(X509_getm_notAfter(x), "99991231235959Z") == 1 &&
             X509_set_pubkey(x, key) == 1 && X509_sign(x, key, EVP_sha256()) > 0;
    BN_free(bn);
    if (ok) return x;
    X509_free(x);
    return NULL;
}

static int load(netcert *c, const char *cp, const char *kp) {
    char cd[DER_MAX], kd[DER_MAX];
    long cn = tgc_read(cp, cd, sizeof cd), kn = tgc_read(kp, kd, sizeof kd);
    const uint8_t *p = (const uint8_t *)cd, *q = (const uint8_t *)kd;
    if (cn > 0 && kn > 0) {
        c->cert = d2i_X509(NULL, &p, cn);
        c->key = d2i_PrivateKey(EVP_PKEY_EC, NULL, &q, kn);
    }
    memset(kd, 0, sizeof kd);
    return c->cert && c->key && X509_check_private_key(c->cert, c->key) == 1 ? 0 : -1;
}

/* the key first: a certificate without its key is made again */
static int store(const netcert *c, const char *cp, const char *kp) {
    uint8_t *cd = NULL, *kd = NULL;
    int cn = i2d_X509(c->cert, &cd), kn = i2d_PrivateKey(c->key, &kd);
    int r = cn > 0 && cn < DER_MAX && kn > 0 && kn < DER_MAX && tgc_write_atomic(kp, kd, (size_t)kn, 0600) == 0 &&
            tgc_write_atomic(cp, cd, (size_t)cn, 0644) == 0 ? 0 : -1;
    if (kd) OPENSSL_cleanse(kd, (size_t)kn);
    OPENSSL_free(kd);
    OPENSSL_free(cd);
    return r;
}

int netcert_load(netcert *c) {
    char cp[TGC_PATH_MAX], kp[TGC_PATH_MAX];
    tgc_join(cp, sizeof cp, TG_PATH_DATA, TG_FILE_LINK_CERT);
    tgc_join(kp, sizeof kp, TG_PATH_DATA, TG_FILE_LINK_KEY);
    memset(c, 0, sizeof *c);
    if (load(c, cp, kp) < 0) {
        X509_free(c->cert);
        EVP_PKEY_free(c->key);
        c->key = new_key();
        c->cert = c->key ? new_cert(c->key) : NULL;
        if (!c->cert || store(c, cp, kp) < 0) return -1;
    }
    return netcert_hash(c->cert, c->hash);
}
