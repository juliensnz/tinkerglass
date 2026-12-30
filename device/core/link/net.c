// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * The listener: libwebsockets on one thread, with TLS (BoringSSL) and a certificate from each side:
 *   GET /link   a paired phone: its certificate's SHA-256 is in link_phones. Then each binary message is
 *               one frame of the control link, both ways, until either side ends, the link goes or the
 *               phone is forgotten.
 *   GET /pair   while core.settings has the pairing window open, one phone at a time: the goggles send
 *               SHA-256 of a random value, the phone sends its own value, the goggles reveal theirs, the
 *               phone sends its name (text). Both show 6 digits; the goggles ask the wearer, then send one
 *               byte: 1 paired, 0 not. The commitment leaves someone in between one guess in a million,
 *               where digits from the TLS session alone could be ground until both sides match.
 * A request with an Origin header is a web page, not an app: refused.
 * Everything here but the serve threads runs on the listener's thread.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <libwebsockets.h>
#include <netinet/in.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "mdns.h"
#include "netcert.h"
#include "netstate.h"
#include "pairing.h"
#include "tgc.h"

#define HDR 8                                        /* the control link's frame header (conn.c) */
#define MSG_MAX (HDR + TG_LIMIT_LINK_STREAM_CHUNK)   /* one frame, the largest a stream sends */
#define LABEL "EXPORTER-tinkerglass-pair"
#define TICK_US (500 * LWS_US_PER_MS)
#define ASK_US (100 * LWS_US_PER_MS)

enum { PATH_NONE, PATH_LINK, PATH_PAIR };
enum { P_COMMIT, P_NONCE, P_REVEAL, P_NAME, P_ASK, P_VERDICT };

/* A phone's WebSocket: libwebsockets keeps one per connection. */
typedef struct phone {
    struct lws *ws;
    struct phone *next;
    int path;
    char addr[INET_ADDRSTRLEN];
    uint8_t hash[PAIR_HASH];
    pair_phone who;
    /* /link */
    int slot;
    struct lws *plain;                   /* our end of the socket pair to the server */
    uint8_t *in, *out;                   /* a message from the phone; LWS_PRE bytes and a frame from the server */
    size_t in_n, in_off, out_n;
    int in_whole, out_whole;
    int64_t since;                       /* one of them has been waiting to leave since then, or 0 */
    /* /pair */
    int step, yes;
    int64_t until;
    lws_sorted_usec_list_t timer;
    uint8_t own[32], theirs[32];
    char name[PAIR_NAME], digits[PAIR_DIGITS + 1];
} phone;

typedef struct slot {
    atomic_int used;
    int n, fd;
    char name[PAIR_NAME];
} slot;

static net_server g_srv;
static netcert g_cert;
static slot g_slot[TG_LIMIT_LINK_NET_MAX];
static atomic_int g_stop, g_running;
static struct lws_context *g_ctx;
static pthread_mutex_t g_ctx_lock = PTHREAD_MUTEX_INITIALIZER;   /* against net_stop waking it as it goes */
static struct lws_vhost *g_vhost;        /* listens on g_on */
static in_addr_t g_on;
static phone *g_phones, *g_pairing;
static lws_sorted_usec_list_t g_tick;
static int g_said;

static int port(void) {
#ifdef TG_HOST
    const char *p = getenv("TG_TEST_NET_PORT");   /* tests run side by side */
    if (p && atoi(p) > 0) return atoi(p);
#endif
    return TG_LIMIT_LINK_NET_PORT;
}

/* ends a connection from outside its own callbacks */
static void drop(struct lws *w) { lws_set_timeout(w, PENDING_TIMEOUT_USER_REASON_BASE, LWS_TO_KILL_ASYNC); }

/* ---- who connects ---------------------------------------------------------------------------- */

/* A phone is on the link itself: the network of the address we listen on, not behind a router. */
static int on_link(int fd) {
    struct sockaddr_in p;
    socklen_t pl = sizeof p;
    struct ifaddrs *all, *i;
    int ok = 0;
    if (getpeername(fd, (struct sockaddr *)&p, &pl) < 0 || p.sin_family != AF_INET || getifaddrs(&all) < 0) return 0;
    for (i = all; i && !ok; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !i->ifa_netmask) continue;
        in_addr_t a = ((struct sockaddr_in *)(void *)i->ifa_addr)->sin_addr.s_addr;
        in_addr_t m = ((struct sockaddr_in *)(void *)i->ifa_netmask)->sin_addr.s_addr;
        ok = a == g_on && (a & m) == (p.sin_addr.s_addr & m);
    }
    freeifaddrs(all);
    return ok;
}

/* 0, or -1: then the vhost is not served at all */
static int tls_options(SSL_CTX *ctx) {
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);   /* every connection proves its key again */
    return SSL_CTX_use_certificate(ctx, g_cert.cert) == 1 && SSL_CTX_use_PrivateKey(ctx, g_cert.key) == 1 &&
           SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) == 1 &&
           SSL_CTX_set1_groups_list(ctx, "P-256") == 1 &&      /* X25519 takes shares that fix the secret */
           SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:"
                                        "ECDHE-ECDSA-CHACHA20-POLY1305") == 1 ? 0 : -1;
}

/* The phone's certificate, whose key TLS has checked it holds. */
static int peer_hash(struct lws *w, uint8_t hash[PAIR_HASH]) {
    SSL *ssl = lws_get_ssl(w);
    X509 *x = ssl ? SSL_get_peer_certificate(ssl) : NULL;
    int ok = x && netcert_p256(x) && netcert_hash(x, hash) == 0;
    X509_free(x);
    return ok ? 0 : -1;
}

static int path_of(struct lws *w) {
    char uri[16];
    if (lws_hdr_copy(w, uri, sizeof uri, WSI_TOKEN_GET_URI) <= 0) return PATH_NONE;
    return !strcmp(uri, "/link") ? PATH_LINK : !strcmp(uri, "/pair") ? PATH_PAIR : PATH_NONE;
}

static slot *free_slot(void) {
    for (int i = 0; i < TG_LIMIT_LINK_NET_MAX; i++) if (!atomic_load(&g_slot[i].used)) return &g_slot[i];
    return NULL;
}

/* An HTTP status to turn a request away with, or 0. */
static unsigned refusal(struct lws *w, int upgrade) {
    uint8_t hash[PAIR_HASH];
    pair_phone who;
    int path = path_of(w), known;
    if (path == PATH_NONE) return HTTP_STATUS_NOT_FOUND;
    if (lws_hdr_total_length(w, WSI_TOKEN_ORIGIN) > 0) return HTTP_STATUS_FORBIDDEN;     /* a web page, not an app */
    if (!upgrade) return HTTP_STATUS_BAD_REQUEST;
    if (peer_hash(w, hash) < 0) return HTTP_STATUS_FORBIDDEN;
    if (path == PATH_PAIR) return !pair_is_open() ? HTTP_STATUS_FORBIDDEN : g_pairing ? HTTP_STATUS_CONFLICT : 0;
    if ((known = pair_known(hash, &who)) <= 0) return known < 0 ? HTTP_STATUS_SERVICE_UNAVAILABLE : HTTP_STATUS_FORBIDDEN;
    return free_slot() ? 0 : HTTP_STATUS_SERVICE_UNAVAILABLE;
}

/* 0 for a request to serve, else what the callback returns */
static int turn_away(struct lws *w, int upgrade) {
    char addr[INET6_ADDRSTRLEN] = "";
    if (!lws_get_ssl(w)) return -1;      /* never without TLS */
    unsigned status = refusal(w, upgrade);
    if (!status) return 0;
    lws_get_peer_simple(w, addr, sizeof addr);
    g_srv.log('I', "network: request from %s refused (%u)", addr, status);
    if (lws_return_http_status(w, status, NULL) < 0) return -1;
    return upgrade ? 1 : lws_http_transaction_completed(w) ? -1 : 0;
}

/* ---- pairing --------------------------------------------------------------------------------- */

static int random_value(uint8_t out[32]) { return RAND_bytes(out, 32) == 1 ? 0 : -1; }

static int digits_of(phone *p) {
    uint8_t secret[32], mac[32];
    unsigned n = 0;
    HMAC_CTX *h = HMAC_CTX_new();
    int ok = h && SSL_export_keying_material(lws_get_ssl(p->ws), secret, sizeof secret, LABEL, sizeof LABEL - 1, (const uint8_t *)"", 0, 1) == 1 &&
             HMAC_Init_ex(h, secret, sizeof secret, EVP_sha256(), NULL) == 1 && HMAC_Update(h, g_cert.hash, 32) == 1 &&
             HMAC_Update(h, p->hash, 32) == 1 && HMAC_Update(h, p->own, 32) == 1 && HMAC_Update(h, p->theirs, 32) == 1 &&
             HMAC_Final(h, mac, &n) == 1 && n == 32;
    HMAC_CTX_free(h);
    OPENSSL_cleanse(secret, sizeof secret);
    if (!ok) return -1;
    uint32_t v = (uint32_t)mac[0] << 24 | (uint32_t)mac[1] << 16 | (uint32_t)mac[2] << 8 | mac[3];
    snprintf(p->digits, sizeof p->digits, "%06u", (unsigned)(v % 1000000));
    return 0;
}

static void pair_poll(lws_sorted_usec_list_t *t) {
    phone *p = lws_container_of(t, phone, timer);
    int yes = pair_answered(p->digits);
    if (yes < 0 && tgc_mono_ms() < p->until && pair_is_open()) {
        lws_sul_schedule(g_ctx, 0, &p->timer, pair_poll, ASK_US);
        return;
    }
    if (yes == 1 && pair_commit(p->hash, p->name, p->digits) < 0) {
        g_srv.log('E', "cannot pair \"%s\": %s", p->name, errno == ENOSPC ? "too many phones are paired" :
                  errno == ECANCELED ? "the pairing page was left" : strerror(errno));
        yes = 0;
    }
    pair_ask_clear();
    g_srv.log('I', "\"%s\" %s", p->name, yes == 1 ? "paired" : yes == 0 ? "not paired" : "not answered");
    p->yes = yes == 1;
    p->step = P_VERDICT;
    lws_set_timeout(p->ws, PENDING_TIMEOUT_USER_REASON_BASE, TG_LIMIT_LINK_NET_HANDSHAKE_MS / 1000);
    lws_callback_on_writable(p->ws);
}

static int pair_start(phone *p) {
    g_pairing = p;
    p->step = P_COMMIT;
    if (random_value(p->own) < 0) return -1;
    lws_set_timeout(p->ws, PENDING_TIMEOUT_USER_REASON_BASE, TG_LIMIT_LINK_NET_HANDSHAKE_MS / 1000);
    lws_callback_on_writable(p->ws);
    return 0;
}

static int send_small(struct lws *w, const uint8_t *b, size_t n) {
    uint8_t m[LWS_PRE + 32];
    memcpy(m + LWS_PRE, b, n);
    return lws_write(w, m + LWS_PRE, n, LWS_WRITE_BINARY) < (int)n ? -1 : 0;
}

static int pair_writable(phone *p) {
    if (p->step == P_COMMIT) {
        uint8_t commit[32];
        SHA256(p->own, sizeof p->own, commit);
        p->step = P_NONCE;
        return send_small(p->ws, commit, sizeof commit);
    }
    if (p->step == P_REVEAL) {
        p->step = P_NAME;
        return send_small(p->ws, p->own, sizeof p->own);
    }
    if (p->step != P_VERDICT) return 0;
    uint8_t r = (uint8_t)p->yes;
    send_small(p->ws, &r, 1);
    lws_close_reason(p->ws, LWS_CLOSE_STATUS_NORMAL, NULL, 0);
    return -1;
}

/* Short messages, each whole. While the wearer decides the phone sends nothing: anything else ends it. */
static int pair_received(phone *p, const uint8_t *b, size_t n) {
    int whole = lws_is_first_fragment(p->ws) && lws_is_final_fragment(p->ws) && !lws_remaining_packet_payload(p->ws);
    int binary = lws_frame_is_binary(p->ws);
    if (whole && binary && p->step == P_NONCE && n == sizeof p->theirs) {
        memcpy(p->theirs, b, n);
        p->step = P_REVEAL;
        lws_callback_on_writable(p->ws);
        return 0;
    }
    if (whole && !binary && p->step == P_NAME && n < sizeof p->name && pair_valid_name((const char *)b, n)) {
        memcpy(p->name, b, n);
        p->name[n] = 0;
        if (digits_of(p) < 0 || pair_ask(p->digits, p->name) < 0) return -1;
        g_srv.log('I', "\"%s\" at %s asks to pair", p->name, p->addr);
        p->step = P_ASK;
        p->until = tgc_mono_ms() + TG_LIMIT_LINK_PAIR_ANSWER_MS;
        lws_set_timeout(p->ws, NO_PENDING_TIMEOUT, 0);
        lws_sul_schedule(g_ctx, 0, &p->timer, pair_poll, ASK_US);
        return 0;
    }
    g_srv.log('W', "pairing broke off at %s", p->addr);
    return -1;
}

static void pair_end(phone *p) {
    lws_sul_cancel(&p->timer);
    if (p->step == P_ASK) {
        pair_ask_clear();
        g_srv.log('I', "\"%s\" left before an answer", p->name);
    }
    if (g_pairing == p) g_pairing = NULL;
}

/* ---- the control link: messages to and from the server's socket ------------------------------- */

static size_t frame_size(const uint8_t *b) {
    return HDR + (b[4] | (size_t)b[5] << 8 | (size_t)b[6] << 16 | (size_t)b[7] << 24);
}

/* A frame as conn.c's read_frame takes it: anything else from a phone ends its connection. */
static int frame_ok(const uint8_t *b, size_t n) {
    return n >= HDR && b[0] == 'T' && b[1] == 1 && !b[3] && frame_size(b) == n &&
           n - HDR <= (b[2] ? TG_LIMIT_LINK_STREAM_CHUNK : TG_LIMIT_LINK_PAYLOAD_MAX);
}

static void *serve_thread(void *arg) {
    slot *s = arg;
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    g_srv.serve(s->n, s->fd, s->name);
    close(s->fd);
    atomic_store(&s->used, 0);
    return NULL;
}

static int link_start(phone *p) {
    int sp[2];
    slot *s = free_slot();
    if (pair_known(p->hash, &p->who) != 1 || !s) return -1;
    p->in = malloc(MSG_MAX);
    p->out = malloc(LWS_PRE + MSG_MAX);
    if (!p->in || !p->out || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) < 0) return -1;
    p->plain = lws_adopt_descriptor_vhost(g_vhost, LWS_ADOPT_RAW_FILE_DESC, (lws_sock_file_fd_type){ .filefd = sp[0] }, "server", p->ws);
    if (!p->plain) { close(sp[1]); return -1; }      /* sp[0] is closed for us */
    lws_set_opaque_user_data(p->plain, p);
    s->fd = sp[1];
    memcpy(s->name, p->who.name, sizeof s->name);
    atomic_store(&s->used, 1);
    p->slot = s->n;
    g_srv.log('I', "phone %d: \"%s\" at %s", s->n, s->name, p->addr);
    pthread_t t;
    if (pthread_create(&t, NULL, serve_thread, s) != 0) { close(sp[1]); atomic_store(&s->used, 0); return -1; }
    pthread_detach(t);
    lws_set_timeout(p->ws, NO_PENDING_TIMEOUT, 0);
    return 0;
}

/* what is left of the phone's message; the phone waits while the server does not read */
static int to_server(phone *p) {
    while (p->in_off < p->in_n) {
        ssize_t k = send(lws_get_socket_fd(p->plain), p->in + p->in_off, p->in_n - p->in_off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (k < 0 && errno == EINTR) continue;
        if (k < 0 && errno == EAGAIN) {
            if (!p->since) p->since = tgc_mono_ms();
            lws_rx_flow_control(p->ws, 0);
            lws_callback_on_writable(p->plain);
            return 0;
        }
        if (k <= 0) return -1;
        p->in_off += (size_t)k;
    }
    p->in_n = p->in_off = 0;
    p->in_whole = 0;
    p->since = 0;
    lws_rx_flow_control(p->ws, 1);
    return 0;
}

static int link_received(phone *p, const uint8_t *b, size_t n) {
    if (p->in_whole || !lws_frame_is_binary(p->ws) || n > MSG_MAX - p->in_n) return -1;
    memcpy(p->in + p->in_n, b, n);
    p->in_n += n;
    if (!lws_is_final_fragment(p->ws) || lws_remaining_packet_payload(p->ws)) return 0;
    if (!frame_ok(p->in, p->in_n)) return -1;
    p->in_whole = 1;
    return to_server(p);
}

/* The server's frames, one at a time: the next is read once the phone took this one. */
static int from_server(phone *p) {
    uint8_t *f = p->out + LWS_PRE;
    while (!p->out_whole) {
        size_t want = p->out_n < HDR ? HDR : frame_size(f);
        if (want > MSG_MAX) return -1;
        if (p->out_n < want) {
            ssize_t k = recv(lws_get_socket_fd(p->plain), f + p->out_n, want - p->out_n, MSG_DONTWAIT);
            if (k < 0 && errno == EINTR) continue;
            if (k < 0 && errno == EAGAIN) return 0;
            if (k <= 0) return -1;       /* the server ended this connection */
            p->out_n += (size_t)k;
        }
        p->out_whole = p->out_n >= HDR && p->out_n == frame_size(f);
    }
    lws_rx_flow_control(p->plain, 0);
    lws_callback_on_writable(p->ws);
    return 0;
}

static int link_writable(phone *p) {
    if (!p->out_whole) return 0;
    size_t n = p->out_n;
    p->out_n = 0;
    p->out_whole = 0;
    if (lws_write(p->ws, p->out + LWS_PRE, n, LWS_WRITE_BINARY) < (int)n) return -1;
    lws_rx_flow_control(p->plain, 1);
    return 0;
}

/* ---- callbacks ------------------------------------------------------------------------------- */

static void phone_gone(phone *p) {
    for (phone **q = &g_phones; *q; q = &(*q)->next) if (*q == p) { *q = p->next; break; }
    if (p->path == PATH_PAIR) pair_end(p);
    if (p->plain) {
        lws_set_opaque_user_data(p->plain, NULL);
        drop(p->plain);                  /* the server reads the end of its socket */
    }
    free(p->in);
    free(p->out);
    memset(p, 0, sizeof *p);
}

static int on_phone(struct lws *w, enum lws_callback_reasons why, void *user, void *in, size_t n) {
    phone *p = user;
    switch (why) {
    case LWS_CALLBACK_FILTER_NETWORK_CONNECTION: return !on_link((int)(intptr_t)in);
    case LWS_CALLBACK_OPENSSL_LOAD_EXTRA_SERVER_VERIFY_CERTS: return tls_options(user);
    case LWS_CALLBACK_OPENSSL_PERFORM_CLIENT_CERT_VERIFICATION:
        X509_STORE_CTX_set_error(user, X509_V_OK);   /* nobody signs a phone's certificate: its hash decides later */
        return 0;
    case LWS_CALLBACK_HTTP: return turn_away(w, 0);
    case LWS_CALLBACK_HTTP_CONFIRM_UPGRADE: return turn_away(w, 1);
    case LWS_CALLBACK_ESTABLISHED:
        memset(p, 0, sizeof *p);
        p->ws = w;
        p->path = path_of(w);
        p->next = g_phones;
        g_phones = p;
        lws_get_peer_simple(w, p->addr, sizeof p->addr);
        if (peer_hash(w, p->hash) < 0) return -1;
        return p->path == PATH_PAIR ? pair_start(p) : link_start(p);
    case LWS_CALLBACK_RECEIVE: return p->path == PATH_PAIR ? pair_received(p, in, n) : link_received(p, in, n);
    case LWS_CALLBACK_SERVER_WRITEABLE: return p->path == PATH_PAIR ? pair_writable(p) : link_writable(p);
    case LWS_CALLBACK_CLOSED: phone_gone(p); return 0;
    default: return 0;
    }
}

/* our end of the socket pair */
static int on_server(struct lws *w, enum lws_callback_reasons why, void *user, void *in, size_t n) {
    phone *p = lws_get_opaque_user_data(w);
    (void)user; (void)in; (void)n;
    switch (why) {
    case LWS_CALLBACK_RAW_RX_FILE: return p ? from_server(p) : -1;
    case LWS_CALLBACK_RAW_WRITEABLE_FILE: return p ? to_server(p) : -1;
    case LWS_CALLBACK_RAW_CLOSE_FILE:
        if (p) { p->plain = NULL; drop(p->ws); }
        return 0;
    default: return 0;
    }
}

static const struct lws_protocols PROTOCOLS[] = {
    { .name = "phone", .callback = on_phone, .per_session_data_size = sizeof(phone), .rx_buffer_size = 4096 },
    { .name = "server", .callback = on_server },
    LWS_PROTOCOL_LIST_TERM
};

/* ---- the listener ---------------------------------------------------------------------------- */

/* The address to listen on: the Network mod's, while its link is up and a phone has a use for it. */
static in_addr_t wanted(void) {
    net_link l;
    return net_link_read(&l) && (pair_phones(NULL) != 0 || pair_is_open()) ? l.addr.s_addr : INADDR_ANY;
}

static lws_sorted_usec_list_t g_bonjour;

static void bonjour(lws_sorted_usec_list_t *timer) {
    mdns_run();
    /* Bound work on the TLS thread even on a busy multicast network. */
    int delay = mdns_wait_ms(100);
    if (delay >= 0) lws_sul_schedule(g_ctx, 0, timer, bonjour, delay ? delay * LWS_US_PER_MS : 1);
}

static void stop_bonjour(void) {
    lws_sul_cancel(&g_bonjour);
    mdns_stop();
}

static void listen_on(struct lws_context *ctx, in_addr_t want) {
    static char address[INET_ADDRSTRLEN];            /* the vhost keeps the pointer */
    struct lws_context_creation_info i = {
        .port = port(), .iface = address, .protocols = PROTOCOLS, .vhost_name = "phones",
        /* without the first two the library serves plain HTTP: the certificate comes from tls_options */
        .options = LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT | LWS_SERVER_OPTION_CREATE_VHOST_SSL_CTX |
                   LWS_SERVER_OPTION_REQUIRE_VALID_OPENSSL_CLIENT_CERT | LWS_SERVER_OPTION_SNI_FALLBACK |
                   LWS_SERVER_OPTION_DISABLE_IPV6 | LWS_SERVER_OPTION_FAIL_UPON_UNABLE_TO_BIND,
        .keepalive_timeout = 2, .timeout_secs = TG_LIMIT_LINK_NET_HANDSHAKE_MS / 1000,
    };
    inet_ntop(AF_INET, &want, address, sizeof address);
    g_on = want;
    g_vhost = lws_create_vhost(ctx, &i);
    if (g_vhost) {
        g_said = 0;
        g_srv.log('I', "network: listening on %s:%d", address, port());
        mdns_start((struct in_addr){ .s_addr = want }, port(), g_srv.log);
        bonjour(&g_bonjour);
        return;
    }
    g_on = INADDR_ANY;
    if (!g_said++) g_srv.log('W', "network: cannot listen on %s:%d", address, port());
}

static void tick(lws_sorted_usec_list_t *t) {
    struct lws_context *ctx = g_ctx;
    in_addr_t want = wanted();
    if (g_vhost && want != g_on) {
        stop_bonjour();
        lws_vhost_destroy(g_vhost);      /* and its connections */
        g_vhost = NULL;
        g_on = INADDR_ANY;
        g_srv.log('I', "network: closed");
    } else if (!g_vhost && want != INADDR_ANY) listen_on(ctx, want);
    int64_t now = tgc_mono_ms();
    for (phone *p = g_phones; p; p = p->next) {
        pair_phone who;
        if (p->path != PATH_LINK) continue;
        if (pair_known(p->hash, &who) != 1) {
            g_srv.log('I', "phone %d: \"%s\" was forgotten", p->slot, p->who.name);
            drop(p->ws);
        } else if (p->since && now - p->since > TG_LIMIT_LINK_NET_STALL_MS) {
            g_srv.log('I', "phone %d: its server stopped reading", p->slot);
            drop(p->ws);
        }
    }
    lws_sul_schedule(ctx, 0, t, tick, TICK_US);
}

static void library_log(int level, const char *line) {
    g_srv.log(level & LLL_ERR ? 'E' : 'W', "network: %.*s", (int)strcspn(line, "\n"), line);
}

static void *listen_thread(void *arg) {
    (void)arg;
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    lws_set_log_level(LLL_ERR | LLL_WARN, library_log);
    struct sigaction pipe_was;
    sigaction(SIGPIPE, NULL, &pipe_was);
    struct lws_context *ctx = lws_create_context(&(struct lws_context_creation_info){
        .options = LWS_SERVER_OPTION_EXPLICIT_VHOSTS | LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT,
        .protocols = PROTOCOLS,
        /* a phone that left the Wi-Fi says nothing: its place is free again after about 25 s */
        .ka_time = 10, .ka_probes = 3, .ka_interval = 5,
        .fd_limit_per_thread = 32,
    });
    sigaction(SIGPIPE, &pipe_was, NULL);             /* the library ignores it for the process, and so for every child */
    if (!ctx) g_srv.log('E', "network: cannot start");
    else {
        pthread_mutex_lock(&g_ctx_lock);
        g_ctx = ctx;
        pthread_mutex_unlock(&g_ctx_lock);
        lws_sul_schedule(ctx, 0, &g_tick, tick, 1);
        while (!atomic_load(&g_stop) && lws_service(ctx, 0) >= 0) {}
        pthread_mutex_lock(&g_ctx_lock);
        g_ctx = NULL;
        pthread_mutex_unlock(&g_ctx_lock);
        stop_bonjour();
        lws_context_destroy(ctx);
    }
    atomic_store(&g_running, 0);
    return NULL;
}

void net_start(const net_server *s) {
    g_srv = *s;
    pair_close();                        /* an earlier session's window and question */
    if (netcert_load(&g_cert) < 0) { g_srv.log('E', "network: no certificate"); return; }
    for (int i = 0; i < TG_LIMIT_LINK_NET_MAX; i++) g_slot[i].n = i;
    atomic_store(&g_running, 1);
    pthread_t t;
    if (pthread_create(&t, NULL, listen_thread, NULL) == 0) pthread_detach(t);
    else { atomic_store(&g_running, 0); g_srv.log('E', "network: no thread"); }
}

void net_stop(void) {
    atomic_store(&g_stop, 1);
    pthread_mutex_lock(&g_ctx_lock);
    if (g_ctx) lws_cancel_service(g_ctx);
    pthread_mutex_unlock(&g_ctx_lock);
    for (int t = 0; t < 100; t++) {
        int left = atomic_load(&g_running);
        for (int i = 0; i < TG_LIMIT_LINK_NET_MAX; i++) left += atomic_load(&g_slot[i].used);
        if (!left) return;
        tgc_sleep_ms(10);
    }
}
