// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "net.h"

#include <arpa/inet.h>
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

#include "crypto.h"
#include "mdns.h"
#include "netstate.h"
#include "pake.h"
#include "pairing.h"
#include "tgc.h"

#define MAGIC "TGL1"
#define NONCE 32
#define MAC 32
#define TAG 16
#define RECORD_MAX (TG_LIMIT_LINK_PAYLOAD_MAX + 8)     /* a whole frame */
#define HELLO (4 + PAIR_ID + NONCE)
enum { ST_OK, ST_UNKNOWN, ST_NO_PAIRING, ST_BUSY };

typedef struct direction { uint8_t key[32]; uint64_t count; } direction;

typedef struct conn {
    int slot, fd;                        /* fd: the phone's */
    int generation;                      /* listener generation at accept */
    atomic_int used;
    char peer[INET_ADDRSTRLEN];
    direction rx, tx;
    pair_phone phone;
    int plain;                           /* the server's end of the socket pair */
} conn;

static net_server g_srv;
static conn g_conn[TG_LIMIT_LINK_NET_MAX];
static atomic_int g_stop, g_drop, g_running;       /* g_drop: the link went; counts up */
static char g_tried[PAIR_CODE + 1];                /* the code g_tries counts for (under pair_lock) */
static int g_tries;

static void block_signals(void) {
    sigset_t s;
    sigfillset(&s);
    pthread_sigmask(SIG_BLOCK, &s, NULL);
}

/* ---- where to listen ------------------------------------------------------------------------ */

/* The address to listen on: the Network mod's, while its link is up and a phone has a use for it. */
static in_addr_t wanted(void) {
    net_link l;
    char code[PAIR_CODE + 1];
    if (!net_link_read(&l)) return INADDR_ANY;
    int n = pair_phones(NULL);
    return n > 0 || (n == 0 && pair_code(code)) ? l.addr.s_addr : INADDR_ANY;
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

/* ---- records -------------------------------------------------------------------------------- */

/* exactly n bytes before `deadline`; also ends at the stop */
static int read_full(int fd, uint8_t *b, size_t n, int64_t deadline) {
    while (n) {
        int64_t left = deadline - tgc_mono_ms();
        if (left <= 0 || atomic_load(&g_stop)) return -1;
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        int r = poll(&pf, 1, left > 200 ? 200 : (int)left);
        if (r < 0 && errno != EINTR) return -1;
        if (r <= 0) continue;
        ssize_t k = read(fd, b, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        b += k;
        n -= (size_t)k;
    }
    return 0;
}

/* Keep checking for link loss even when the peer stops draining its socket. */
static int write_full(const conn *c, int fd, const uint8_t *b, size_t n) {
    int64_t deadline = tgc_mono_ms() + TG_LIMIT_LINK_NET_STALL_MS;
    while (n) {
        int64_t left = deadline - tgc_mono_ms();
        if (left <= 0 || atomic_load(&g_drop) != c->generation) return -1;
        ssize_t k = send(fd, b, n, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (k < 0 && errno == EINTR) continue;
        if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (atomic_load(&g_stop)) return -1;
            struct pollfd pf = { .fd = fd, .events = POLLOUT };
            if (poll(&pf, 1, left > 200 ? 200 : (int)left) < 0 && errno != EINTR) return -1;
            continue;
        }
        if (k <= 0) return -1;
        b += k;
        n -= (size_t)k;
    }
    return 0;
}

static void nonce_of(const direction *d, uint8_t nonce[12]) {
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(d->count >> (8 * i));
}

static uint32_t record_len(const uint8_t b[4]) {
    return b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}

static int send_record(conn *c, const uint8_t *data, size_t n) {
    static __thread uint8_t out[4 + RECORD_MAX + TAG];
    uint8_t nonce[12];
    for (int i = 0; i < 4; i++) out[i] = (uint8_t)(n >> (8 * i));
    nonce_of(&c->tx, nonce);
    c->tx.count++;
    link_aead_seal(c->tx.key, nonce, out, 4, data, n, out + 4, out + 4 + n);
    return write_full(c, c->fd, out, 4 + n + TAG);
}

/* a whole record (length, ciphertext, tag) into `plain`; its size, or -1 when it is not the phone's */
static int open_record(conn *c, const uint8_t *rec, uint32_t n, uint8_t *plain) {
    uint8_t nonce[12];
    nonce_of(&c->rx, nonce);
    c->rx.count++;
    return link_aead_open(c->rx.key, nonce, rec, 4, rec + 4, n, rec + 4 + n, plain) < 0 ? -1 : (int)n;
}

/* ---- handshake ------------------------------------------------------------------------------ */

static void mac(const uint8_t *key, size_t keylen, const char *label, const uint8_t *seed, size_t n, uint8_t out[MAC]) {
    uint8_t m[16 + PAIR_ID + 2 * NONCE];
    size_t l = strlen(label);
    memcpy(m, label, l);
    memcpy(m + l, seed, n);
    link_hmac_sha256(key, keylen, m, l + n, out);
}

static void refuse(conn *c, uint8_t status) { (void)write_full(c, c->fd, &status, 1); }

/* Whether a phone's proof for the code on the goggles is right. After a few wrong ones the code ends, and a
 * right one is no longer told apart: several connections at once get no more tries. */
static int pair_check(const char *code, int right) {
    char now[PAIR_CODE + 1];
    int lock = pair_lock();
    int ok = lock >= 0 && pair_code(now) && !strcmp(now, code);
    if (ok && g_tries >= TG_LIMIT_LINK_PAIR_TRIES && !strcmp(g_tried, code)) ok = 0;
    if (ok && !right) {
        ok = 0;
        if (strcmp(g_tried, code)) { snprintf(g_tried, sizeof g_tried, "%s", code); g_tries = 0; }
        if (++g_tries >= TG_LIMIT_LINK_PAIR_TRIES) {
            if (pair_stop_locked() < 0) g_srv.log('E', "cannot remove exhausted code: %s", strerror(errno));
            else g_tried[0] = 0;
            g_srv.log('W', "pairing ended after %d wrong codes", g_tries);
        }
    }
    if (lock >= 0) close(lock);
    return ok;
}

/* valid UTF-8 without control characters: it goes into a file and on the screen */
static int valid_name(const uint8_t *s, size_t n) {
    if (!n || n >= PAIR_NAME) return 0;
    for (size_t i = 0; i < n;) {
        uint8_t b = s[i];
        size_t k = b < 0x80 ? 0 : b >= 0xc2 && b <= 0xdf ? 1 : (b & 0xf0) == 0xe0 ? 2 : b >= 0xf0 && b <= 0xf4 ? 3 : 9;
        if (k == 9 || i + k >= n + (k == 0) || b < ' ' || b == 0x7f) return 0;
        if ((b == 0xe0 && s[i + 1] < 0xa0) || (b == 0xed && s[i + 1] > 0x9f) || (b == 0xf0 && s[i + 1] < 0x90) ||
            (b == 0xf4 && s[i + 1] > 0x8f)) return 0;
        for (size_t j = 1; j <= k; j++) if ((s[i + j] & 0xc0) != 0x80) return 0;
        i += k + 1;
    }
    return 1;
}

/* The phone proved it knows the code: its name, then its id and key. The code works once. */
static void pair(conn *c, const char *code, int64_t deadline) {
    uint8_t rec[4 + RECORD_MAX + TAG], name[RECORD_MAX], out[PAIR_ID + PAIR_KEY];
    if (read_full(c->fd, rec, 4, deadline) < 0) return;
    uint32_t n = record_len(rec);
    if (!n || n > RECORD_MAX || read_full(c->fd, rec + 4, n + TAG, deadline) < 0 || open_record(c, rec, n, name) < 0 ||
        !valid_name(name, n)) return;
    char text[PAIR_NAME], now[PAIR_CODE + 1];
    memcpy(text, name, n);
    text[n] = 0;
    int lock = pair_lock();
    int ok = lock >= 0 && c->generation == atomic_load(&g_drop) && pair_code(now) && !strcmp(now, code);
    if (ok && g_tries >= TG_LIMIT_LINK_PAIR_TRIES && !strcmp(g_tried, code)) ok = 0;
    if (ok && pair_stop_locked() < 0) {
        g_srv.log('E', "cannot consume pairing code: %s", strerror(errno));
        ok = 0;
    }
    if (ok && pair_add(text, &c->phone) < 0) {
        g_srv.log('E', "cannot pair \"%s\": %s", text, errno == ENOSPC ? "too many phones are paired" : strerror(errno));
        ok = 0;
    }
    if (lock >= 0) close(lock);
    if (!ok) return;
    g_srv.log('I', "paired \"%s\" at %s", text, c->peer);
    memcpy(out, c->phone.id, PAIR_ID);
    memcpy(out + PAIR_ID, c->phone.key, PAIR_KEY);
    (void)send_record(c, out, sizeof out);
}

static void record_keys(conn *c, const uint8_t key[PAIR_KEY], const uint8_t *seed, size_t n) {
    c->rx.count = c->tx.count = 0;
    mac(key, PAIR_KEY, "tgl1-c2s", seed, n, c->rx.key);
    mac(key, PAIR_KEY, "tgl1-s2c", seed, n, c->tx.key);
}

/* The phone proves the code first, so a wrong guess learns nothing and is counted. */
static void pairing(conn *c, const char *code, const uint8_t *seed, size_t n, int64_t deadline) {
    const uint8_t *sid = seed + PAIR_ID;
    uint8_t out[1 + NONCE + PAKE_SHARE], got[PAKE_SHARE + MAC], secret[32], key[PAKE_KEY], m[MAC];
    uint8_t *share = out + 1 + NONCE;
    if (link_pake_start(code, sid, 2 * NONCE, secret, share) < 0) return;
    out[0] = ST_OK;
    memcpy(out + 1, sid + NONCE, NONCE);
    if (write_full(c, c->fd, out, sizeof out) < 0 || read_full(c->fd, got, sizeof got, deadline) < 0) return;
    int right = link_pake_finish(secret, got, sid, 2 * NONCE, got, share, key) == 0;
    if (right) {
        mac(key, sizeof key, "tgl1-client", seed, n, m);
        right = link_ct_equal(m, got + PAKE_SHARE, MAC);
    }
    if (!pair_check(code, right)) {
        g_srv.log('W', "%s: wrong pairing code", c->peer);
        return;
    }
    mac(key, sizeof key, "tgl1-server", seed, n, m);
    if (write_full(c, c->fd, m, MAC) < 0) return;
    record_keys(c, key, seed, n);
    pair(c, code, deadline);
}

/* 1: a paired phone, its keys set. 0: nothing to serve (refused, failed, or it only paired). */
static int handshake(conn *c) {
    static const uint8_t none[PAIR_ID];
    int64_t deadline = tgc_mono_ms() + TG_LIMIT_LINK_NET_HANDSHAKE_MS;
    uint8_t hello[HELLO], seed[PAIR_ID + 2 * NONCE], m[MAC], got[MAC], out[1 + NONCE + MAC];
    if (read_full(c->fd, hello, sizeof hello, deadline) < 0 || memcmp(hello, MAGIC, 4)) return 0;
    memcpy(seed, hello + 4, PAIR_ID + NONCE);
    if (link_random(seed + PAIR_ID + NONCE, NONCE) < 0) return 0;
    if (!memcmp(seed, none, PAIR_ID)) {
        char code[PAIR_CODE + 1];
        if (pair_code(code)) pairing(c, code, seed, sizeof seed, deadline);
        else refuse(c, ST_NO_PAIRING);
        return 0;
    }
    pair_phone all[TG_LIMIT_LINK_KEYS_MAX];
    int n = pair_phones(all), i = 0;
    if (n < 0) return 0;
    while (i < n && memcmp(all[i].id, seed, PAIR_ID)) i++;
    if (i == n) { refuse(c, ST_UNKNOWN); return 0; }
    c->phone = all[i];
    const uint8_t *key = c->phone.key;
    out[0] = ST_OK;
    memcpy(out + 1, seed + PAIR_ID + NONCE, NONCE);
    mac(key, PAIR_KEY, "tgl1-server", seed, sizeof seed, out + 1 + NONCE);
    if (write_full(c, c->fd, out, sizeof out) < 0 || read_full(c->fd, got, sizeof got, deadline) < 0) return 0;
    mac(key, PAIR_KEY, "tgl1-client", seed, sizeof seed, m);
    if (!link_ct_equal(m, got, MAC)) {
        g_srv.log('W', "%s: wrong key", c->peer);
        return 0;
    }
    record_keys(c, key, seed, sizeof seed);
    return 1;
}

/* ---- a connection ---------------------------------------------------------------------------- */

static void *serve_thread(void *arg) {
    conn *c = arg;
    block_signals();
    g_srv.serve(c->slot, c->plain, c->phone.name);
    close(c->plain);
    return NULL;
}

static int still_paired(const conn *c) {
    pair_phone all[TG_LIMIT_LINK_KEYS_MAX];
    int n = pair_phones(all);
    if (n < 0) return 0;
    for (int i = 0; i < n; i++)
        if (!memcmp(all[i].id, c->phone.id, PAIR_ID)) return link_ct_equal(all[i].key, c->phone.key, PAIR_KEY);
    return 0;
}

/* Records in, frames out, and back, until either side ends, the link goes or the phone is forgotten. */
static void relay(conn *c, int fd) {
    static __thread uint8_t rec[4 + RECORD_MAX + TAG], buf[RECORD_MAX];
    size_t have = 0;
    int64_t checked = tgc_mono_ms();
    for (;;) {
        int stop = atomic_load(&g_stop);
        struct pollfd pf[2] = { { .fd = c->fd, .events = stop ? 0 : POLLIN }, { .fd = fd, .events = POLLIN } };
        if (poll(pf, 2, stop ? 0 : 200) < 0 && errno != EINTR) return;
        if (atomic_load(&g_drop) != c->generation) return;
        if (tgc_mono_ms() - checked > 1000) {
            if (!still_paired(c)) return;
            checked = tgc_mono_ms();
        }
        if (pf[1].revents & (POLLIN | POLLHUP)) {
            ssize_t n = read(fd, buf, sizeof buf);
            if (n <= 0 || send_record(c, buf, (size_t)n) < 0) return;
            continue;                    /* answers first: at the stop, until none is left */
        }
        if (stop) return;
        if (!pf[0].revents) continue;
        size_t want = have < 4 ? 4 : 4 + (size_t)record_len(rec) + TAG;
        ssize_t n = read(c->fd, rec + have, want - have);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return;
        have += (size_t)n;
        if (have < 4) continue;
        uint32_t len = record_len(rec);
        if (!len || len > RECORD_MAX) return;
        if (have < 4 + (size_t)len + TAG) continue;
        if (open_record(c, rec, len, buf) < 0 || write_full(c, fd, buf, len) < 0) return;
        have = 0;
    }
}

static void *conn_thread(void *arg) {
    conn *c = arg;
    block_signals();
    int on = 1, idle = 10, every = 5, count = 3, sp[2];
    /* a phone that left the Wi-Fi says nothing: its place is free again after about 25 s */
    setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    setsockopt(c->fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
    setsockopt(c->fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
    setsockopt(c->fd, IPPROTO_TCP, TCP_KEEPINTVL, &every, sizeof every);
    setsockopt(c->fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof count);
    if (handshake(c) && still_paired(c) && c->generation == atomic_load(&g_drop) && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0) {
        pthread_t t;
        c->plain = sp[1];
        g_srv.log('I', "phone %d: \"%s\" at %s", c->slot, c->phone.name, c->peer);
        if (pthread_create(&t, NULL, serve_thread, c) == 0) {
            relay(c, sp[0]);
            shutdown(sp[0], SHUT_RDWR);
            pthread_join(t, NULL);
        } else close(sp[1]);
        close(sp[0]);
    }
    shutdown(c->fd, SHUT_RDWR);
    close(c->fd);
    memset(&c->phone, 0, sizeof c->phone);
    memset(&c->rx, 0, sizeof c->rx);
    memset(&c->tx, 0, sizeof c->tx);
    atomic_store(&c->used, 0);
    return NULL;
}

static void accept_one(int ls, in_addr_t own) {
    struct sockaddr_in a;
    socklen_t al = sizeof a;
    int fd = accept4(ls, (struct sockaddr *)&a, &al, SOCK_CLOEXEC);
    if (fd < 0) return;
    conn *c = NULL;
    if (on_link(own, a.sin_addr.s_addr))
        for (int i = 0; i < TG_LIMIT_LINK_NET_MAX && !c; i++) if (!atomic_load(&g_conn[i].used)) c = &g_conn[i];
    if (!c) {
        uint8_t busy = ST_BUSY;
        (void)send(fd, &busy, 1, MSG_NOSIGNAL | MSG_DONTWAIT);
        close(fd);
        return;
    }
    c->slot = (int)(c - g_conn);
    c->generation = atomic_load(&g_drop);
    c->fd = fd;
    inet_ntop(AF_INET, &a.sin_addr, c->peer, sizeof c->peer);
    atomic_store(&c->used, 1);
    pthread_t t;
    if (pthread_create(&t, NULL, conn_thread, c) == 0) pthread_detach(t);
    else { close(fd); atomic_store(&c->used, 0); }
}

static int listen_on(in_addr_t addr) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(TG_LIMIT_LINK_NET_PORT), .sin_addr.s_addr = addr };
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
    in_addr_t on = INADDR_ANY, want = INADDR_ANY;
    int64_t looked = 0;
    while (!atomic_load(&g_stop)) {
        if (ls < 0 || tgc_mono_ms() - looked >= 500) { want = wanted(); looked = tgc_mono_ms(); }   /* not for each Bonjour packet */
        if (want != on) {
            if (ls >= 0) { mdns_stop(); close(ls); ls = -1; atomic_fetch_add(&g_drop, 1); g_srv.log('I', "network: closed"); }
            on = INADDR_ANY;
            said = want == INADDR_ANY ? 0 : said;
            if (want != INADDR_ANY && (ls = listen_on(want)) >= 0) {
                char b[INET_ADDRSTRLEN];
                on = want;
                said = 0;
                g_srv.log('I', "network: serving paired phones on %s:%d", inet_ntop(AF_INET, &want, b, sizeof b), TG_LIMIT_LINK_NET_PORT);
                mdns_start((struct in_addr){ want }, g_srv.log);
            } else if (want != INADDR_ANY && !said++) g_srv.log('W', "network: cannot listen: %s", strerror(errno));
        }
        if (ls < 0) { tgc_sleep_ms(500); continue; }
        struct pollfd pf[2] = { { .fd = ls, .events = POLLIN }, { .fd = mdns_fd(), .events = POLLIN } };
        if (poll(pf, 2, mdns_wait_ms(500)) > 0 && pf[0].revents) accept_one(ls, on);
        mdns_run();
    }
    mdns_stop();
    if (ls >= 0) close(ls);
    atomic_store(&g_running, 0);
    return NULL;
}

void net_start(const net_server *s) {
    pthread_t t;
    g_srv = *s;
    if (pair_stop() < 0) {
        g_srv.log('E', "network disabled: cannot clear old pairing code: %s", strerror(errno));
        return;
    }
    atomic_store(&g_running, 1);
    if (pthread_create(&t, NULL, listen_thread, NULL) == 0) pthread_detach(t);
    else { atomic_store(&g_running, 0); g_srv.log('E', "network: no thread"); }
}

void net_stop(void) {
    atomic_store(&g_stop, 1);
    for (int t = 0; t < 100; t++) {
        int left = atomic_load(&g_running);
        for (int i = 0; i < TG_LIMIT_LINK_NET_MAX; i++) left += atomic_load(&g_conn[i].used);
        if (!left) return;
        tgc_sleep_ms(10);
    }
}
