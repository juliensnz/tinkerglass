// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * The listener, one thread per phone: TLS 1.2 with a certificate from each side (BearSSL, P-256 only),
 * then an HTTP upgrade to a WebSocket (RFC 6455):
 *   GET /link   a paired phone: its certificate's SHA-256 is in link_phones. Then each binary message is
 *               one frame of the control link, both ways, until either side ends, the link goes or the
 *               phone is forgotten.
 *   GET /pair   while core.settings has the pairing window open, one phone at a time: the goggles send
 *               SHA-256 of a random value, the phone sends its own value, the goggles reveal theirs, the
 *               phone sends its name (text). Both show 6 digits; the goggles ask the wearer, then send one
 *               byte: 1 paired, 0 not. The commitment leaves someone in between one guess in a million,
 *               where digits from the TLS session alone could be ground until both sides match.
 * A request with an Origin header is a web page, not an app: refused.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "net.h"

#include <arpa/inet.h>
#include <bearssl.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "netcert.h"
#include "netstate.h"
#include "pairing.h"
#include "tgc.h"

#define HDR 8                                        /* the control link's frame header (conn.c) */
#define MSG_MAX (HDR + TG_LIMIT_LINK_STREAM_CHUNK)   /* one frame, the largest a stream sends */
#define WS_HDR 14
#define LABEL "EXPORTER-tinkerglass-pair"

/* ---- the phone's certificate: any P-256 one gets through TLS, its hash decides the rest ----- */
/* BearSSL still checks that the phone signed the handshake with the key in it. */
typedef struct peer {
    const br_x509_class *vtable;
    br_x509_decoder_context dec;
    br_sha256_context sha;
    uint8_t hash[PAIR_HASH];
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
    return k->key_type == BR_KEYTYPE_EC && k->key.ec.curve == BR_EC_secp256r1 ? 0 : BR_ERR_X509_WRONG_KEY_TYPE;
}
static const br_x509_class peer_class = { sizeof(peer), p_start_chain, p_start_cert, p_append, p_end_cert, p_end_chain, p_pkey };

/* ---- connections ----------------------------------------------------------------------------- */

typedef struct conn {
    int slot, fd;
    atomic_int used;
    char addr[INET_ADDRSTRLEN];
    br_ssl_server_context sc;
    br_sslio_context io;
    peer ph;
    pair_phone phone;
    int plain;                           /* the server's end of the socket pair */
    int64_t deadline;                    /* of the step under way (handshake, upgrade, pairing) */
    uint8_t buf[BR_SSL_BUFSIZE_BIDI];
} conn;

static net_server g_srv;
static netcert g_cert;
static conn *g_conn;                     /* TG_LIMIT_LINK_NET_MAX of them */
static atomic_int g_stop, g_drop, g_running, g_pairing;   /* g_drop: the link went (counts up) */

static void block_signals(void) {
    sigset_t s;
    sigfillset(&s);
    pthread_sigmask(SIG_BLOCK, &s, NULL);
}

/* blocking reads and writes for the steps before the relay, until c->deadline */
static int io_read(void *ctx, unsigned char *b, size_t n) {
    conn *c = ctx;
    for (;;) {
        int64_t left = c->deadline - tgc_mono_ms();
        if (left <= 0 || atomic_load(&g_stop)) return -1;
        struct pollfd pf = { .fd = c->fd, .events = POLLIN };
        int r = poll(&pf, 1, left > 200 ? 200 : (int)left);
        if (r < 0 && errno != EINTR) return -1;
        if (r <= 0) continue;
        ssize_t k = recv(c->fd, b, n, 0);
        if (k < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        return k > 0 ? (int)k : -1;
    }
}
static int io_write(void *ctx, const unsigned char *b, size_t n) {
    conn *c = ctx;
    for (;;) {
        int64_t left = c->deadline - tgc_mono_ms();
        if (left <= 0 || atomic_load(&g_stop)) return -1;
        struct pollfd pf = { .fd = c->fd, .events = POLLOUT };
        int r = poll(&pf, 1, left > 200 ? 200 : (int)left);
        if (r < 0 && errno != EINTR) return -1;
        if (r <= 0) continue;
        ssize_t k = send(c->fd, b, n, MSG_NOSIGNAL);
        if (k < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        return k > 0 ? (int)k : -1;
    }
}

static br_x509_certificate g_chain;      /* g_cert's, set once by net_start */
static br_ec_private_key g_sk;

static void tls_setup(conn *c) {
    static const uint16_t suites[] = { BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 };
    /* BearSSL asks for a certificate only when it has an issuer to name: an empty name, which fits nobody's */
    static unsigned char no_name[] = { 0x30, 0x00 };
    static const br_x500_name issuers[] = { { no_name, sizeof no_name } };
    br_ssl_engine_context *e = &c->sc.eng;
    br_ssl_server_zero(&c->sc);
    br_ssl_engine_set_versions(e, BR_TLS12, BR_TLS12);
    br_ssl_engine_set_suites(e, suites, 1);
    br_ssl_engine_set_ec(e, &br_ec_p256_m31);       /* P-256 alone: X25519 takes shares that fix the secret */
    br_ssl_server_set_single_ec(&c->sc, &g_chain, 1, &g_sk, BR_KEYTYPE_SIGN, 0, &br_ec_p256_m31, &br_ecdsa_i31_sign_asn1);
    br_ssl_engine_set_hash(e, br_sha256_ID, &br_sha256_vtable);
    br_ssl_engine_set_prf_sha256(e, &br_tls12_sha256_prf);
    br_ssl_engine_set_aes_ctr(e, &br_aes_ct64_ctr_vtable);
    br_ssl_engine_set_ghash(e, &br_ghash_ctmul64);
    br_ssl_engine_set_gcm(e, &br_sslrec_in_gcm_vtable, &br_sslrec_out_gcm_vtable);
    br_ssl_engine_set_ecdsa(e, &br_ecdsa_i31_vrfy_asn1);
    c->ph.vtable = &peer_class;
    br_ssl_engine_set_x509(e, &c->ph.vtable);
    br_ssl_server_set_trust_anchor_names(&c->sc, issuers, 1);
    br_ssl_engine_add_flags(e, BR_OPT_NO_RENEGOTIATION);
    br_ssl_engine_set_buffer(e, c->buf, sizeof c->buf, 1);
}

/* ---- the WebSocket upgrade ------------------------------------------------------------------- */

enum { PATH_LINK, PATH_PAIR };

static void http_status(conn *c, const char *status) {
    char out[160];
    int l = snprintf(out, sizeof out, "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status);
    if (br_sslio_write_all(&c->io, out, (size_t)l) == 0) br_sslio_flush(&c->io);
}

/* The request, and the answer to it: PATH_*, or -1 when it was turned away (and told why). */
static int upgrade(conn *c) {
    char req[2048], key[32] = "", out[192];
    size_t n = 0;
    while (n < 4 || memcmp(req + n - 4, "\r\n\r\n", 4)) {
        if (n == sizeof req - 1) { http_status(c, "431 Request Header Fields Too Large"); return -1; }
        if (br_sslio_read(&c->io, req + n, 1) < 0) return -1;
        n++;
    }
    req[n] = 0;
    int path = !strncmp(req, "GET /link HTTP/1.1\r\n", 20) ? PATH_LINK : !strncmp(req, "GET /pair HTTP/1.1\r\n", 20) ? PATH_PAIR : -1;
    const char *k = strcasestr(req, "\r\nSec-WebSocket-Key:");
    if (k) sscanf(k + 20, " %28[A-Za-z0-9+/=]", key);
    const char *refused = path < 0 ? "404 Not Found"
                        : strcasestr(req, "\r\nOrigin:") ? "403 Forbidden"            /* a web page, not an app */
                        : !strcasestr(req, "\r\nUpgrade: websocket\r\n") || strlen(key) != 24 ? "400 Bad Request"
                        : NULL;
    if (!refused && path == PATH_LINK) {
        int known = pair_known(c->ph.hash, &c->phone);
        if (known <= 0) refused = known < 0 ? "503 Service Unavailable" : "403 Forbidden";
    }
    if (!refused && path == PATH_PAIR && !pair_is_open()) refused = "403 Forbidden";
    if (!refused && path == PATH_PAIR && atomic_exchange(&g_pairing, 1)) refused = "409 Conflict";
    if (refused) {
        g_srv.log('I', "phone %d: %s refused (%.3s)", c->slot, path == PATH_PAIR ? "pairing" : "request", refused);
        http_status(c, refused);
        return -1;
    }
    uint8_t sha[20];
    br_sha1_context h;
    br_sha1_init(&h);
    br_sha1_update(&h, key, 24);
    br_sha1_update(&h, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", 36);
    br_sha1_out(&h, sha);
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char accept[29];
    for (int i = 0, o = 0; i < 21; i += 3) {
        uint32_t v = (uint32_t)sha[i] << 16 | (i + 1 < 20 ? sha[i + 1] << 8 : 0) | (i + 2 < 20 ? sha[i + 2] : 0);
        for (int j = 0; j < 4; j++) accept[o++] = i * 4 / 3 + j <= 26 ? b64[v >> (18 - 6 * j) & 63] : '=';
    }
    accept[28] = 0;
    int l = snprintf(out, sizeof out, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                      "Sec-WebSocket-Accept: %s\r\n\r\n", accept);
    if (br_sslio_write_all(&c->io, out, (size_t)l) < 0 || br_sslio_flush(&c->io) < 0) {
        if (path == PATH_PAIR) atomic_store(&g_pairing, 0);
        return -1;
    }
    return path;
}

/* ---- pairing --------------------------------------------------------------------------------- */

/* One short message from the phone (masked, whole), of this opcode; its length, or -1. */
static int ws_small(conn *c, int opcode, uint8_t *b, size_t cap) {
    uint8_t h[6];
    if (br_sslio_read_all(&c->io, h, 2) < 0 || h[0] != (0x80 | opcode) || !(h[1] & 0x80)) return -1;
    size_t n = h[1] & 0x7f;
    if (n > 125 || n > cap || br_sslio_read_all(&c->io, h + 2, 4) < 0 || (n && br_sslio_read_all(&c->io, b, n) < 0)) return -1;
    for (size_t i = 0; i < n; i++) b[i] ^= h[2 + i % 4];
    return (int)n;
}

static int ws_put(conn *c, const uint8_t *b, size_t n) {
    uint8_t h[2] = { 0x82, (uint8_t)n };
    return br_sslio_write_all(&c->io, h, 2) < 0 || br_sslio_write_all(&c->io, b, n) < 0 || br_sslio_flush(&c->io) < 0 ? -1 : 0;
}

static void sha256(const void *a, size_t n, uint8_t out[32]) {
    br_sha256_context s;
    br_sha256_init(&s);
    br_sha256_update(&s, a, n);
    br_sha256_out(&s, out);
}

/* Is the phone still there? It sends nothing while the wearer decides; anything, or its end, cancels. */
static int phone_waits(conn *c) {
    if (br_ssl_engine_current_state(&c->sc.eng) & BR_SSL_RECVAPP) return 0;
    struct pollfd pf = { .fd = c->fd, .events = POLLIN };
    return poll(&pf, 1, 0) == 0;
}

static void pair(conn *c) {
    uint8_t own[32], commit[32], theirs[32], secret[32], mac[32], name[TG_LIMIT_LINK_PHONE_NAME_MAX + 1];
    c->deadline = tgc_mono_ms() + TG_LIMIT_LINK_NET_HANDSHAKE_MS;
    br_hmac_drbg_context rng;
    const char *seeder_name;
    br_prng_seeder seeder = br_prng_seeder_system(&seeder_name);
    br_hmac_drbg_init(&rng, &br_sha256_vtable, NULL, 0);
    if (!seeder || !seeder(&rng.vtable)) return;
    br_hmac_drbg_generate(&rng, own, sizeof own);
    sha256(own, sizeof own, commit);
    int nl;
    if (ws_put(c, commit, 32) < 0 || ws_small(c, 2, theirs, 32) != 32 || ws_put(c, own, 32) < 0 ||
        (nl = ws_small(c, 1, name, sizeof name - 1)) <= 0 || !pair_valid_name((const char *)name, (size_t)nl)) {
        g_srv.log('W', "phone %d: pairing broke off at %s", c->slot, c->addr);
        return;
    }
    name[nl] = 0;
    if (!br_ssl_key_export(&c->sc.eng, secret, sizeof secret, LABEL, "", 0)) return;
    br_hmac_key_context k;
    br_hmac_context h;
    br_hmac_key_init(&k, &br_sha256_vtable, secret, sizeof secret);
    br_hmac_init(&h, &k, 0);
    br_hmac_update(&h, g_cert.hash, 32);
    br_hmac_update(&h, c->ph.hash, 32);
    br_hmac_update(&h, own, 32);
    br_hmac_update(&h, theirs, 32);
    br_hmac_out(&h, mac);
    char digits[PAIR_DIGITS + 1];
    snprintf(digits, sizeof digits, "%06u", (unsigned)(((uint32_t)mac[0] << 24 | (uint32_t)mac[1] << 16 | (uint32_t)mac[2] << 8 | mac[3]) % 1000000));
    memset(secret, 0, sizeof secret);
    if (pair_ask(digits, (const char *)name) < 0) return;
    g_srv.log('I', "phone %d: \"%s\" at %s asks to pair", c->slot, name, c->addr);
    int64_t end = tgc_mono_ms() + TG_LIMIT_LINK_PAIR_ANSWER_MS;
    int yes = -1;
    while (yes < 0 && tgc_mono_ms() < end && !atomic_load(&g_stop) && pair_is_open() && phone_waits(c)) {
        yes = pair_answered(digits);
        if (yes < 0) tgc_sleep_ms(100);
    }
    if (yes == 1 && pair_add(c->ph.hash, (const char *)name) < 0) {
        g_srv.log('E', "cannot pair \"%s\": %s", name, errno == ENOSPC ? "too many phones are paired" : strerror(errno));
        yes = 0;
    }
    pair_ask_clear();
    if (yes == 1) pair_close();          /* one phone per opening */
    g_srv.log('I', "phone %d: \"%s\" %s", c->slot, name, yes == 1 ? "paired" : yes == 0 ? "not paired" : "not answered");
    uint8_t r = yes == 1;
    c->deadline = tgc_mono_ms() + TG_LIMIT_LINK_NET_HANDSHAKE_MS;
    ws_put(c, &r, 1);
}

/* ---- the relay ------------------------------------------------------------------------------- */

static int still_paired(conn *c) {
    pair_phone p;
    return pair_known(c->ph.hash, &p) == 1;
}

/* A frame as conn.c's read_frame takes it: anything else from a phone ends its connection. */
static int frame_ok(const uint8_t *b, size_t n) {
    if (n < HDR || b[0] != 'T' || b[1] != 1 || b[3]) return 0;
    uint32_t len = b[4] | (uint32_t)b[5] << 8 | (uint32_t)b[6] << 16 | (uint32_t)b[7] << 24;
    return len == n - HDR && len <= (b[2] ? TG_LIMIT_LINK_STREAM_CHUNK : TG_LIMIT_LINK_PAYLOAD_MAX);
}

static int write_full(int fd, const uint8_t *b, size_t n) {
    while (n) {
        ssize_t k = send(fd, b, n, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        b += k;
        n -= (size_t)k;
    }
    return 0;
}

typedef struct ws_in {
    uint8_t h[WS_HDR];
    size_t hn, need;                     /* the frame header so far, and its size once known */
    size_t left, off;                    /* this frame's payload: still to come, done */
    int op, fin;                         /* this frame's */
    int msg_op;                          /* the message under way (binary), 0 between messages */
    size_t have;                         /* its bytes */
    uint8_t *msg;
    uint8_t ctl[125];                    /* a control frame's payload */
} ws_in;

/* Bytes from the phone. 0: go on; -1: the connection ends (a close, or something this side does not take).
 * A ping's pong goes to reply (*rn its size) when no other is waiting. */
static int ws_feed(ws_in *w, const uint8_t *b, size_t n, int sp, uint8_t *reply, size_t *rn) {
    while (n) {
        if (!w->need || w->hn < w->need) {
            w->h[w->hn++] = *b++;
            n--;
            if (w->hn == 2) {
                size_t l = w->h[1] & 0x7f;
                if (!(w->h[1] & 0x80) || (w->h[0] & 0x70)) return -1;   /* a client masks; no extensions */
                w->need = 2 + (l == 126 ? 2 : l == 127 ? 8 : 0) + 4;
            }
            if (!w->need || w->hn < w->need) continue;
            uint64_t l = w->h[1] & 0x7f;
            if (l >= 126) {
                size_t k = l == 126 ? 2 : 8;
                l = 0;
                for (size_t i = 0; i < k; i++) l = l << 8 | w->h[2 + i];
            }
            w->op = w->h[0] & 0x0f;
            w->fin = w->h[0] & 0x80;
            if (w->op >= 8) {
                if (l > 125 || !w->fin) return -1;
            } else if (w->op == 0 ? !w->msg_op : (w->msg_op || w->op != 2)) return -1;   /* binary messages only */
            else if (w->have + l > MSG_MAX) return -1;
            if (w->op == 2) w->msg_op = 2;
            w->left = (size_t)l;
            w->off = 0;
        }
        const uint8_t *mask = w->h + w->need - 4;
        size_t take = w->left < n ? w->left : n;
        for (size_t i = 0; i < take; i++) {
            uint8_t v = b[i] ^ mask[(w->off + i) % 4];
            if (w->op >= 8) w->ctl[w->off + i] = v;
            else w->msg[w->have + i] = v;
        }
        w->off += take;
        if (w->op < 8) w->have += take;
        b += take;
        n -= take;
        w->left -= take;
        if (w->left) continue;
        w->hn = w->need = 0;
        if (w->op == 8) return -1;       /* close */
        if (w->op == 9 && !*rn) { reply[0] = 0x8a; reply[1] = (uint8_t)w->off; memcpy(reply + 2, w->ctl, w->off); *rn = 2 + w->off; }
        if (w->op >= 8 || !w->fin) continue;
        if (!frame_ok(w->msg, w->have) || write_full(sp, w->msg, w->have) < 0) return -1;
        w->have = 0;
        w->msg_op = 0;
    }
    return 0;
}

static size_t ws_header(uint8_t *h, size_t n) {
    h[0] = 0x82;
    if (n < 126) { h[1] = (uint8_t)n; return 2; }
    if (n < 65536) { h[1] = 126; h[2] = (uint8_t)(n >> 8); h[3] = (uint8_t)n; return 4; }
    h[1] = 127;
    for (int i = 0; i < 8; i++) h[2 + i] = (uint8_t)((uint64_t)n >> (56 - 8 * i));
    return 10;
}

/* Frames from the server to the phone and messages from the phone to the server, on BearSSL's engine
 * (not its blocking wrapper), so neither direction waits for the other. */
static void relay(conn *c, int sp, int drop) {
    br_ssl_engine_context *e = &c->sc.eng;
    uint8_t *in = malloc(MSG_MAX), *out = malloc(WS_HDR + MSG_MAX), *frame = malloc(MSG_MAX);
    uint8_t pong[2 + 125];
    size_t pn = 0, olen = 0, ooff = 0, fhave = 0;
    ws_in w = { .msg = in };
    int64_t checked = tgc_mono_ms(), stalled = 0;
    if (!in || !out || !frame) goto out;
    fcntl(c->fd, F_SETFL, fcntl(c->fd, F_GETFL) | O_NONBLOCK);
    for (;;) {
        if (atomic_load(&g_stop) || atomic_load(&g_drop) != drop) break;
        if (tgc_mono_ms() - checked > 1000) {
            if (!still_paired(c)) { g_srv.log('I', "phone %d: \"%s\" was forgotten", c->slot, c->phone.name); break; }
            checked = tgc_mono_ms();
        }
        unsigned st = br_ssl_engine_current_state(e);
        if (st & BR_SSL_CLOSED) break;
        int moved = 0;
        if (st & BR_SSL_SENDREC) {
            size_t n;
            uint8_t *b = br_ssl_engine_sendrec_buf(e, &n);
            ssize_t k = send(c->fd, b, n, MSG_NOSIGNAL);
            if (k > 0) { br_ssl_engine_sendrec_ack(e, (size_t)k); moved = 1; stalled = 0; }
            else if (k < 0 && errno != EAGAIN && errno != EINTR) break;
            else if (!stalled) stalled = tgc_mono_ms();
            else if (tgc_mono_ms() - stalled > TG_LIMIT_LINK_NET_STALL_MS) { g_srv.log('I', "phone %d: stopped reading", c->slot); break; }
        }
        if (st & BR_SSL_RECVAPP) {
            size_t n;
            uint8_t *b = br_ssl_engine_recvapp_buf(e, &n);
            if (ws_feed(&w, b, n, sp, pong, &pn) < 0) break;
            br_ssl_engine_recvapp_ack(e, n);
            moved = 1;
        }
        if (!olen && pn) { memcpy(out, pong, pn); olen = pn; pn = 0; }
        if (!olen) {                     /* a frame from the server, whole, then as one message */
            size_t want = fhave < HDR ? HDR : HDR + (frame[4] | (size_t)frame[5] << 8 | (size_t)frame[6] << 16 | (size_t)frame[7] << 24);
            if (want > MSG_MAX) break;
            ssize_t k = want > fhave ? recv(sp, frame + fhave, want - fhave, MSG_DONTWAIT) : 0;
            if (k == 0 && want > fhave) break;           /* the server ended this connection */
            if (k > 0) { fhave += (size_t)k; moved = 1; }
            else if (k < 0 && errno != EAGAIN && errno != EINTR) break;
            if (fhave >= HDR && fhave == HDR + (frame[4] | (size_t)frame[5] << 8 | (size_t)frame[6] << 16 | (size_t)frame[7] << 24)) {
                size_t h = ws_header(out, fhave);
                memcpy(out + h, frame, fhave);
                olen = h + fhave;
                ooff = fhave = 0;
            }
        }
        if (olen && (st & BR_SSL_SENDAPP)) {
            size_t n;
            uint8_t *b = br_ssl_engine_sendapp_buf(e, &n);
            if (n > olen - ooff) n = olen - ooff;
            memcpy(b, out + ooff, n);
            br_ssl_engine_sendapp_ack(e, n);
            ooff += n;
            if (ooff == olen) { olen = ooff = 0; br_ssl_engine_flush(e, 0); }
            moved = 1;
        }
        if (moved) continue;
        st = br_ssl_engine_current_state(e);
        struct pollfd pf[2] = { { .fd = c->fd, .events = (short)((st & BR_SSL_RECVREC ? POLLIN : 0) | (st & BR_SSL_SENDREC ? POLLOUT : 0)) },
                                { .fd = sp, .events = olen ? 0 : POLLIN } };
        if (poll(pf, 2, 200) < 0 && errno != EINTR) break;
        if ((st & BR_SSL_RECVREC) && (pf[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            size_t n;
            uint8_t *b = br_ssl_engine_recvrec_buf(e, &n);
            ssize_t k = recv(c->fd, b, n, 0);
            if (k > 0) br_ssl_engine_recvrec_ack(e, (size_t)k);
            else if (k == 0 || (errno != EAGAIN && errno != EINTR)) break;
        }
    }
out:
    free(in);
    free(out);
    free(frame);
}

static void *serve_thread(void *arg) {
    conn *c = arg;
    block_signals();
    g_srv.serve(c->slot, c->plain, c->phone.name);
    close(c->plain);
    return NULL;
}

static void *conn_thread(void *arg) {
    conn *c = arg;
    block_signals();
    int on = 1, idle = 10, every = 5, count = 3, sp[2] = { -1, -1 }, drop = atomic_load(&g_drop);
    /* a phone that left the Wi-Fi says nothing: its place is free again after about 25 s */
    setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    setsockopt(c->fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
    setsockopt(c->fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
    setsockopt(c->fd, IPPROTO_TCP, TCP_KEEPINTVL, &every, sizeof every);
    setsockopt(c->fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof count);
    tls_setup(c);
    c->deadline = tgc_mono_ms() + TG_LIMIT_LINK_NET_HANDSHAKE_MS;
    br_sslio_init(&c->io, &c->sc.eng, io_read, c, io_write, c);
    int path = -1;
    if (!br_ssl_server_reset(&c->sc)) g_srv.log('E', "phone %d: cannot start TLS (no random numbers?)", c->slot);
    else if (br_sslio_flush(&c->io) < 0) {
        int err = br_ssl_engine_last_error(&c->sc.eng);
        if (err != BR_ERR_IO) g_srv.log('I', "phone %d: TLS failed at %s (error %d)", c->slot, c->addr, err);
    } else path = upgrade(c);
    if (path == PATH_PAIR) {
        pair(c);
        atomic_store(&g_pairing, 0);
    } else if (path == PATH_LINK && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0) {
        struct timeval tv = { .tv_sec = TG_LIMIT_LINK_NET_STALL_MS / 1000 };
        setsockopt(sp[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);   /* a server that stops reading */
        pthread_t t;
        g_srv.log('I', "phone %d: \"%s\" at %s", c->slot, c->phone.name, c->addr);
        c->plain = sp[1];
        if (pthread_create(&t, NULL, serve_thread, c) == 0) {
            relay(c, sp[0], drop);
            shutdown(sp[0], SHUT_RDWR);
            pthread_join(t, NULL);
        } else close(sp[1]);
        close(sp[0]);
    }
    if (path >= 0) {                     /* says goodbye if it can, briefly */
        c->deadline = tgc_mono_ms() + 500;
        fcntl(c->fd, F_SETFL, fcntl(c->fd, F_GETFL) & ~O_NONBLOCK);
        br_sslio_close(&c->io);
    }
    shutdown(c->fd, SHUT_RDWR);
    close(c->fd);
    memset(&c->phone, 0, sizeof c->phone);
    memset(c->ph.hash, 0, sizeof c->ph.hash);
    atomic_store(&c->used, 0);
    return NULL;
}

/* ---- the listener ---------------------------------------------------------------------------- */

/* The address to listen on: the Network mod's, while its link is up and a phone has a use for it. */
static in_addr_t wanted(void) {
    net_link l;
    return net_link_read(&l) && (pair_phones(NULL) != 0 || pair_is_open()) ? l.addr.s_addr : INADDR_ANY;
}

/* A phone is on the link itself: the network of the address we listen on, not behind a router. */
static int on_link(in_addr_t own, in_addr_t peer) {
    struct ifaddrs *all, *i;
    int ok = 0;
    if (getifaddrs(&all) < 0) return 0;
    for (i = all; i && !ok; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !i->ifa_netmask) continue;
        in_addr_t a = ((struct sockaddr_in *)(void *)i->ifa_addr)->sin_addr.s_addr;
        in_addr_t m = ((struct sockaddr_in *)(void *)i->ifa_netmask)->sin_addr.s_addr;
        ok = a == own && (a & m) == (peer & m);
    }
    freeifaddrs(all);
    return ok;
}

static void accept_one(int ls, in_addr_t own) {
    struct sockaddr_in a;
    socklen_t al = sizeof a;
    int fd = accept4(ls, (struct sockaddr *)&a, &al, SOCK_CLOEXEC);
    if (fd < 0) return;
    conn *c = NULL;
    if (on_link(own, a.sin_addr.s_addr))
        for (int i = 0; i < TG_LIMIT_LINK_NET_MAX && !c; i++) if (!atomic_load(&g_conn[i].used)) c = &g_conn[i];
    if (!c) { close(fd); return; }       /* nothing is said before TLS */
    c->slot = (int)(c - g_conn);
    c->fd = fd;
    inet_ntop(AF_INET, &a.sin_addr, c->addr, sizeof c->addr);
    atomic_store(&c->used, 1);
    pthread_t t;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &at, conn_thread, c) != 0) { close(fd); atomic_store(&c->used, 0); }
    pthread_attr_destroy(&at);
}

static int port(void) {
#ifdef TG_HOST
    const char *p = getenv("TG_TEST_NET_PORT");   /* tests run side by side */
    if (p && atoi(p) > 0) return atoi(p);
#endif
    return TG_LIMIT_LINK_NET_PORT;
}

static int listen_on(in_addr_t addr) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port()), .sin_addr.s_addr = addr };
    int on = 1, fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) == 0 && listen(fd, 4) == 0) return fd;
    int e = errno;
    close(fd);
    errno = e;
    return -1;
}

static void *listen_thread(void *arg) {
    (void)arg;
    block_signals();
    int ls = -1, said = 0;
    in_addr_t on = INADDR_ANY;
    while (!atomic_load(&g_stop)) {
        in_addr_t want = wanted();
        if (want != on) {
            if (ls >= 0) { close(ls); ls = -1; atomic_fetch_add(&g_drop, 1); g_srv.log('I', "network: closed"); }
            on = INADDR_ANY;
            if (want == INADDR_ANY) said = 0;
            else if ((ls = listen_on(want)) >= 0) {
                char b[INET_ADDRSTRLEN];
                on = want;
                said = 0;
                g_srv.log('I', "network: listening on %s:%d", inet_ntop(AF_INET, &want, b, sizeof b), port());
            } else if (!said++) g_srv.log('W', "network: cannot listen: %s", strerror(errno));
        }
        if (ls < 0) { tgc_sleep_ms(500); continue; }
        struct pollfd pf = { .fd = ls, .events = POLLIN };
        if (poll(&pf, 1, 500) > 0) accept_one(ls, on);
    }
    if (ls >= 0) close(ls);
    atomic_store(&g_running, 0);
    return NULL;
}

void net_start(const net_server *s) {
    g_srv = *s;
    pair_close();                        /* an earlier session's window and question */
    if (netcert_load(&g_cert) < 0) { g_srv.log('E', "network: no certificate: %s", strerror(errno)); return; }
    g_chain = (br_x509_certificate){ g_cert.der, g_cert.der_len };
    g_sk = (br_ec_private_key){ BR_EC_secp256r1, g_cert.key, sizeof g_cert.key };
    g_conn = calloc(TG_LIMIT_LINK_NET_MAX, sizeof *g_conn);
    if (!g_conn) { g_srv.log('E', "network: no memory"); return; }
    atomic_store(&g_running, 1);
    pthread_t t;
    if (pthread_create(&t, NULL, listen_thread, NULL) == 0) pthread_detach(t);
    else { atomic_store(&g_running, 0); g_srv.log('E', "network: no thread"); }
}

void net_stop(void) {
    atomic_store(&g_stop, 1);
    for (int t = 0; t < 100; t++) {
        int left = atomic_load(&g_running);
        for (int i = 0; g_conn && i < TG_LIMIT_LINK_NET_MAX; i++) left += atomic_load(&g_conn[i].used);
        if (!left) return;
        tgc_sleep_ms(10);
    }
}
