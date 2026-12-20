// SPDX-License-Identifier: AGPL-3.0-or-later
/* The goggles' side of the pairing experiment: one TLS 1.2 connection with a certificate from each side, a
 * WebSocket in it, then the number both screens show. See tls.test.ts.
 *   server <cert.der> <key.raw> [<sha256 of the phone's certificate>]    prints "port N", then the result */
#include <arpa/inet.h>
#include <bearssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LABEL "EXPORTER-tinkerglass-pair"
#define N 32

/* ---- the phone's certificate: any P-256 one is let in here, its hash is what counts ------------ */
/* BearSSL still checks that the phone signed the handshake with the key in it. */
typedef struct {
    const br_x509_class *vtable;
    br_x509_decoder_context dec;
    br_sha256_context sha;
    const uint8_t *pinned;
    uint8_t hash[N];
    int certs;
} peer;

static void p_start_chain(const br_x509_class **c, const char *name) { (void)name; ((peer *)c)->certs = 0; }
static void p_start_cert(const br_x509_class **c, uint32_t len) {
    peer *p = (peer *)c;
    (void)len;
    if (p->certs++) return;
    br_x509_decoder_init(&p->dec, NULL, NULL);
    br_sha256_init(&p->sha);
}
static void p_append(const br_x509_class **c, const unsigned char *b, size_t n) {
    peer *p = (peer *)c;
    if (p->certs != 1) return;
    br_x509_decoder_push(&p->dec, b, n);
    br_sha256_update(&p->sha, b, n);
}
static void p_end_cert(const br_x509_class **c) {
    peer *p = (peer *)c;
    if (p->certs == 1) br_sha256_out(&p->sha, p->hash);
}
static const br_x509_pkey *p_pkey(const br_x509_class *const *c, unsigned *usages) {
    if (usages) *usages = BR_KEYTYPE_SIGN;
    return br_x509_decoder_get_pkey(&((peer *)c)->dec);
}
static unsigned p_end_chain(const br_x509_class **c) {
    peer *p = (peer *)c;
    if (!p->certs) return BR_ERR_X509_EMPTY_CHAIN;
    const br_x509_pkey *k = br_x509_decoder_get_pkey(&p->dec);
    if (!k) return (unsigned)br_x509_decoder_last_error(&p->dec);
    if (k->key_type != BR_KEYTYPE_EC || k->key.ec.curve != BR_EC_secp256r1) return BR_ERR_X509_WRONG_KEY_TYPE;
    return p->pinned && memcmp(p->pinned, p->hash, N) ? BR_ERR_X509_NOT_TRUSTED : 0;
}
static const br_x509_class peer_class = { sizeof(peer), p_start_chain, p_start_cert, p_append, p_end_cert, p_end_chain, p_pkey };

/* ---- plumbing ---------------------------------------------------------------------------------- */

static void die(const char *what, int err) { printf("error %s %d\n", what, err); exit(1); }
static int rd(void *c, unsigned char *b, size_t n) { ssize_t r = read(*(int *)c, b, n); return r > 0 ? (int)r : -1; }
static int wr(void *c, const unsigned char *b, size_t n) { ssize_t r = write(*(int *)c, b, n); return r > 0 ? (int)r : -1; }
static size_t load(const char *path, uint8_t *b, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (!f) die(path, 0);
    size_t n = fread(b, 1, cap, f);
    fclose(f);
    return n;
}
static void sha256(const void *d, size_t n, uint8_t out[N]) {
    br_sha256_context s;
    br_sha256_init(&s);
    br_sha256_update(&s, d, n);
    br_sha256_out(&s, out);
}
static void hex(const char *what, const uint8_t *b) {
    printf("%s ", what);
    for (int i = 0; i < N; i++) printf("%02x", b[i]);
    printf("\n");
}

/* ---- a WebSocket in the TLS connection (RFC 6455), as little of it as the experiment needs ----- */

static int ws_handshake(br_sslio_context *io) {
    char req[2048], key[64] = "", out[256];
    size_t n = 0;
    while (n < 4 || memcmp(req + n - 4, "\r\n\r\n", 4)) {
        if (n == sizeof req - 1 || br_sslio_read(io, req + n, 1) < 0) return -1;
        n++;
    }
    req[n] = 0;
    const char *status = NULL;
    if (strncmp(req, "GET /link HTTP/1.1\r\n", 20)) status = "404 Not Found";
    else if (strcasestr(req, "\r\nOrigin:")) status = "403 Forbidden";      /* a web page, not an app */
    else {
        const char *k = strcasestr(req, "\r\nSec-WebSocket-Key:");
        if (!k || !strcasestr(req, "\r\nUpgrade: websocket\r\n")) status = "400 Bad Request";
        else sscanf(k + 20, " %60[A-Za-z0-9+/=]", key);
        if (!status && strlen(key) != 24) status = "400 Bad Request";
    }
    if (status) {
        int l = snprintf(out, sizeof out, "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status);
        br_sslio_write_all(io, out, (size_t)l);
        br_sslio_flush(io);
        printf("refused %.3s\n", status);
        return -1;
    }
    uint8_t sha[20];
    br_sha1_context c;
    br_sha1_init(&c);
    br_sha1_update(&c, key, 24);
    br_sha1_update(&c, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", 36);
    br_sha1_out(&c, sha);
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char accept[29];
    for (int i = 0, o = 0; i < 21; i += 3) {
        uint32_t v = (uint32_t)sha[i] << 16 | (i + 1 < 20 ? sha[i + 1] << 8 : 0) | (i + 2 < 20 ? sha[i + 2] : 0);
        for (int j = 0; j < 4; j++) accept[o++] = i * 4 / 3 + j <= 26 ? b64[v >> (18 - 6 * j) & 63] : '=';
    }
    accept[28] = 0;
    int l = snprintf(out, sizeof out, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                      "Sec-WebSocket-Accept: %s\r\n\r\n", accept);
    return br_sslio_write_all(io, out, (size_t)l) < 0 || br_sslio_flush(io) < 0 ? -1 : 0;
}

/* One binary message of exactly n bytes from the phone: final, masked, as RFC 6455 wants of a client. */
static int ws_read(br_sslio_context *io, uint8_t *b, size_t n) {
    uint8_t h[6];
    if (n > 125 || br_sslio_read_all(io, h, 6) < 0 || h[0] != 0x82 || h[1] != (0x80 | n) || br_sslio_read_all(io, b, n) < 0) return -1;
    for (size_t i = 0; i < n; i++) b[i] ^= h[2 + i % 4];
    return 0;
}

static int ws_write(br_sslio_context *io, const uint8_t *b, size_t n) {
    uint8_t h[2] = { 0x82, (uint8_t)n };
    return br_sslio_write_all(io, h, 2) < 0 || br_sslio_write_all(io, b, n) < 0 || br_sslio_flush(io) < 0 ? -1 : 0;
}

int main(int argc, char **argv) {
    static uint8_t cert[2048], key[N], pin[N], buf[BR_SSL_BUFSIZE_BIDI];
    static br_ssl_server_context sc;
    static peer ph;
    if (argc < 3) return 2;
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    br_x509_certificate chain = { cert, load(argv[1], cert, sizeof cert) };
    if (load(argv[2], key, N) != N) die("key", 0);
    br_ec_private_key sk = { BR_EC_secp256r1, key, N };
    ph.vtable = &peer_class;
    if (argc > 3) {
        for (int i = 0; i < N; i++) { unsigned v; if (sscanf(argv[3] + 2 * i, "%2x", &v) != 1) return 2; pin[i] = (uint8_t)v; }
        ph.pinned = pin;
    }

    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    if (bind(l, (void *)&a, sizeof a) || listen(l, 1) || getsockname(l, (void *)&a, &al)) die("listen", 0);
    printf("port %d\n", ntohs(a.sin_port));
    int fd = accept(l, NULL, NULL);

    static const uint16_t suites[] = { BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 };
    br_ssl_engine_context *e = &sc.eng;
    br_ssl_server_zero(&sc);
    br_ssl_engine_set_versions(e, BR_TLS12, BR_TLS12);
    br_ssl_engine_set_suites(e, suites, 1);
    br_ssl_engine_set_ec(e, &br_ec_p256_m31);       /* P-256 alone: X25519 takes shares that fix the secret */
    br_ssl_server_set_single_ec(&sc, &chain, 1, &sk, BR_KEYTYPE_SIGN, 0, &br_ec_p256_m31, &br_ecdsa_i31_sign_asn1);
    br_ssl_engine_set_hash(e, br_sha256_ID, &br_sha256_vtable);
    br_ssl_engine_set_prf_sha256(e, &br_tls12_sha256_prf);
    br_ssl_engine_set_aes_ctr(e, &br_aes_ct64_ctr_vtable);
    br_ssl_engine_set_ghash(e, &br_ghash_ctmul64);
    br_ssl_engine_set_gcm(e, &br_sslrec_in_gcm_vtable, &br_sslrec_out_gcm_vtable);
    br_ssl_engine_set_ecdsa(e, &br_ecdsa_i31_vrfy_asn1);
    br_ssl_engine_set_x509(e, &ph.vtable);
    /* BearSSL asks for a certificate only when it has an issuer to name: an empty name, which fits nobody's */
    static unsigned char no_name[] = { 0x30, 0x00 };
    static const br_x500_name issuers[] = { { no_name, sizeof no_name } };
    br_ssl_server_set_trust_anchor_names(&sc, issuers, 1);
    br_ssl_engine_add_flags(e, BR_OPT_NO_RENEGOTIATION);
    br_ssl_engine_set_buffer(e, buf, sizeof buf, 1);
    if (!br_ssl_server_reset(&sc)) die("reset", br_ssl_engine_last_error(e));
    br_sslio_context io;
    br_sslio_init(&io, e, rd, &fd, wr, &fd);
    if (br_sslio_flush(&io) < 0) die("handshake", br_ssl_engine_last_error(e));
    if (ws_handshake(&io) < 0) return 1;

    /* The goggles commit to their nonce before they see the phone's: someone in between gets one guess,
     * instead of trying keys until both numbers match. */
    uint8_t own[N], commit[N], theirs[N], secret[N], mine[N], mac[N];
    arc4random_buf(own, N);
    sha256(own, N, commit);
    if (ws_write(&io, commit, N) < 0 || ws_read(&io, theirs, N) < 0 || ws_write(&io, own, N) < 0)
        die("nonces", br_ssl_engine_last_error(e));
    /* Apple exports with an empty context, which is not the same as none (RFC 5705, 4) */
    if (!br_ssl_key_export(e, secret, N, LABEL, "", 0)) die("export", 0);
    sha256(cert, chain.data_len, mine);

    br_hmac_key_context k;
    br_hmac_context h;
    br_hmac_key_init(&k, &br_sha256_vtable, secret, N);
    br_hmac_init(&h, &k, 0);
    br_hmac_update(&h, mine, N);
    br_hmac_update(&h, ph.hash, N);
    br_hmac_update(&h, own, N);
    br_hmac_update(&h, theirs, N);
    br_hmac_out(&h, mac);
    hex("exporter", secret);
    hex("peer", ph.hash);
    printf("number %06u\n", ((uint32_t)mac[0] << 24 | (uint32_t)mac[1] << 16 | (uint32_t)mac[2] << 8 | mac[3]) % 1000000);
    br_sslio_close(&io);
    return 0;
}
