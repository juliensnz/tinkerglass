// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "mdns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "crypto.h"
#include "tgc.h"

#define ID 16                            /* hex characters of state/link.id */
#define NAME 255                         /* a name in wire form, its root label included */
#define LABEL 63
#define PACKET_IN 9000                   /* RFC 6762, 17 */
#define PACKET_OUT 512                   /* all our records with a question are about 450 bytes */
#define JUMPS 16                         /* compression pointers in one name */
#define BATCH 16                         /* packets read at once, so that a flood does not hold the caller */
#define RIVALS 4                         /* records compared in a simultaneous probe; we have two at most */

enum { T_A = 1, T_PTR = 12, T_TXT = 16, T_SRV = 33, T_ANY = 255 };
enum { C_IN = 1, C_ANY = 255, C_TOP = 0x8000 };   /* the top bit: unicast wanted, or the cache to be flushed */
enum { R_PTR, R_SRV, R_TXT, R_A, R_META, RECORDS };
enum { OURS = 1 << R_PTR | 1 << R_SRV | 1 << R_TXT | 1 << R_A };

typedef struct name { uint8_t b[NAME]; int n; } name;
typedef struct record { name owner; int type, class; uint32_t ttl; const uint8_t *data; size_t at, len; } record;
typedef struct out { uint8_t b[PACKET_OUT]; size_t n; int full; } out;

static struct {
    int fd;
    unsigned ifindex;
    struct in_addr addr, mask;
    mdns_log log;
    char id[ID + 1];
    int instance_n, host_n;              /* from 2 on: the name's number, after a conflict */
    name service, meta, instance, host;
    int live, step;                      /* live: the names are ours; step: probes or announcements sent */
    int64_t next;                        /* the next of those; 0 for none */
    unsigned pending;                    /* records to multicast at `due` */
    int64_t due, last[RECORDS];          /* last: when each was multicast */
    int conflicts;
    int64_t conflict_at;
    int renamed;
} g = { .fd = -1 };

static const struct sockaddr_in *group(void) {
    static struct sockaddr_in a = { .sin_family = AF_INET };
    a.sin_port = htons(TG_MDNS_PORT);
    inet_pton(AF_INET, TG_MDNS_GROUP, &a.sin_addr);
    return &a;
}

static int random_ms(int below) {
    uint16_t r = 0;
    (void)link_random(&r, sizeof r);
    return r % below;
}

/* ---- names and records ---------------------------------------------------------------------- */

/* `label` (or NULL), which may hold any character, then the labels of `rest` */
static void name_set(name *o, const char *label, const char *rest) {
    o->n = 0;
    for (const char *s = label ? label : rest; s;) {
        int own = s == label;
        size_t l = own ? strlen(s) : strcspn(s, ".");
        if (l > LABEL) l = LABEL;
        o->b[o->n++] = (uint8_t)l;
        memcpy(o->b + o->n, s, l);
        o->n += (int)l;
        s = own ? rest : s[l] ? s + l + 1 : NULL;
    }
    o->b[o->n++] = 0;
}

/* length bytes are below 'A', so the whole wire form compares without regard to case */
static int same_name(const name *a, const name *b) {
    if (a->n != b->n) return 0;
    for (int i = 0; i < a->n; i++) {
        uint8_t x = a->b[i], y = b->b[i];
        if (x >= 'A' && x <= 'Z') x |= 0x20;
        if (y >= 'A' && y <= 'Z') y |= 0x20;
        if (x != y) return 0;
    }
    return 1;
}

static void names(void) {
    char instance[LABEL + 1], host[LABEL + 1];
    if (g.instance_n) snprintf(instance, sizeof instance, TG_MDNS_NAME " %.4s (%d)", g.id, g.instance_n);
    else snprintf(instance, sizeof instance, TG_MDNS_NAME " %.4s", g.id);
    if (g.host_n) snprintf(host, sizeof host, TG_MDNS_NAME "-%.4s-%d", g.id, g.host_n);
    else snprintf(host, sizeof host, TG_MDNS_NAME "-%.4s", g.id);
    name_set(&g.service, NULL, TG_MDNS_SERVICE ".local");
    name_set(&g.meta, NULL, "_services._dns-sd._udp.local");
    name_set(&g.instance, instance, TG_MDNS_SERVICE ".local");
    name_set(&g.host, host, "local");
}

static void put(out *o, const void *b, size_t n) {
    if (o->full || n > sizeof o->b - o->n) { o->full = 1; return; }
    memcpy(o->b + o->n, b, n);
    o->n += n;
}
static void put16(out *o, unsigned v) { uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v }; put(o, b, 2); }
static void put_name(out *o, const name *n) { put(o, n->b, (size_t)n->n); }

static const name *owner(int r) { return r == R_PTR ? &g.service : r == R_META ? &g.meta : r == R_A ? &g.host : &g.instance; }
static int type_of(int r) { return r == R_A ? T_A : r == R_SRV ? T_SRV : r == R_TXT ? T_TXT : T_PTR; }
static int shared(int r) { return r == R_PTR || r == R_META; }
static uint32_t ttl_of(int r) { return r == R_A || r == R_SRV ? TG_MDNS_HOST_TTL_S : TG_MDNS_TTL_S; }

static void put_data(out *o, int r) {
    if (r == R_PTR) put_name(o, &g.instance);
    else if (r == R_META) put_name(o, &g.service);
    else if (r == R_A) put(o, &g.addr, 4);
    else if (r == R_SRV) {
        put16(o, 0);
        put16(o, 0);
        put16(o, TG_LIMIT_LINK_NET_PORT);
        put_name(o, &g.host);
    } else {
        char id[8 + ID], *const text[] = { "txtvers=1", id };
        snprintf(id, sizeof id, "id=%s", g.id);
        for (int i = 0; i < 2; i++) {
            uint8_t l = (uint8_t)strlen(text[i]);
            put(o, &l, 1);
            put(o, text[i], l);
        }
    }
}

static void put_record(out *o, int r, int flush, uint32_t ttl) {
    put_name(o, owner(r));
    put16(o, (unsigned)type_of(r));
    put16(o, C_IN | (flush && !shared(r) ? C_TOP : 0));
    put16(o, ttl >> 16);
    put16(o, ttl & 0xffff);
    size_t at = o->n;
    put16(o, 0);
    put_data(o, r);
    if (o->full) return;
    size_t n = o->n - at - 2;
    o->b[at] = (uint8_t)(n >> 8);
    o->b[at + 1] = (uint8_t)n;
}

/* ---- sending -------------------------------------------------------------------------------- */

static void header(out *o, unsigned id, unsigned flags, unsigned q, unsigned an, unsigned ns, unsigned ar) {
    memset(o, 0, sizeof *o);
    unsigned h[] = { id, flags, q, an, ns, ar };
    for (int i = 0; i < 6; i++) put16(o, h[i]);
}

static void send_out(const out *o, const struct sockaddr_in *to) {
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(struct in_pktinfo))]; } c;
    struct iovec io = { .iov_base = (void *)o->b, .iov_len = o->n };
    struct msghdr m = { .msg_name = (void *)to, .msg_namelen = sizeof *to, .msg_iov = &io, .msg_iovlen = 1, .msg_control = &c, .msg_controllen = sizeof c };
    struct in_pktinfo info = { .ipi_ifindex = (int)g.ifindex, .ipi_spec_dst = g.addr };
    if (o->full) return;
    memset(&c, 0, sizeof c);
    c.h.cmsg_level = IPPROTO_IP;
    c.h.cmsg_type = IP_PKTINFO;
    c.h.cmsg_len = CMSG_LEN(sizeof info);
    memcpy(CMSG_DATA(&c.h), &info, sizeof info);
    (void)sendmsg(g.fd, &m, MSG_DONTWAIT | MSG_NOSIGNAL);   /* lost, as any packet may be: the phone asks again */
}

static int count(unsigned bits) { return __builtin_popcount(bits); }

/* What a phone asks for next, sent along (RFC 6763, 12) */
static unsigned extra(unsigned bits) {
    unsigned x = bits & 1 << R_PTR ? 1 << R_SRV | 1 << R_TXT | 1 << R_A : bits & 1 << R_SRV ? 1 << R_A : 0;
    return x & ~bits;
}

static void multicast(unsigned bits, int goodbye) {
    out o;
    unsigned more = goodbye ? 0 : extra(bits);
    header(&o, 0, 0x8400, 0, (unsigned)count(bits), 0, (unsigned)count(more));
    for (int pass = 0; pass < 2; pass++)
        for (int r = 0; r < RECORDS; r++)
            if ((pass ? more : bits) >> r & 1) {
                put_record(&o, r, 1, goodbye ? 0 : ttl_of(r));
                g.last[r] = tgc_mono_ms();
            }
    send_out(&o, group());
}

/* question: a client that is no mDNS one (another port than 5353): its question back, and short TTLs (RFC 6762, 6.7) */
static void unicast(unsigned bits, const struct sockaddr_in *to, const record *question, unsigned id) {
    out o;
    unsigned more = extra(bits);
    header(&o, question ? id : 0, 0x8400, question ? 1 : 0, (unsigned)count(bits), 0, (unsigned)count(more));
    if (question) {
        put_name(&o, &question->owner);
        put16(&o, (unsigned)question->type);
        put16(&o, (unsigned)question->class);
    }
    for (int pass = 0; pass < 2; pass++)
        for (int r = 0; r < RECORDS; r++)
            if ((pass ? more : bits) >> r & 1) put_record(&o, r, !question, question && ttl_of(r) > 10 ? 10 : ttl_of(r));
    send_out(&o, to);
}

static void probe(void) {
    out o;
    header(&o, 0, 0, 2, 0, 3, 0);
    for (int i = 0; i < 2; i++) {
        put_name(&o, i ? &g.host : &g.instance);
        put16(&o, T_ANY);
        put16(&o, C_IN | C_TOP);
    }
    for (int r = R_SRV; r <= R_A; r++) put_record(&o, r, 0, ttl_of(r));
    send_out(&o, group());
}

/* The records again, or for the first time, at most once a second each; a name is defended sooner (RFC 6762, 6). */
static void schedule(unsigned bits, int defend) {
    int64_t now = tgc_mono_ms();
    bits &= ~g.pending;                  /* those are on their way: a flood of questions does not put them off */
    for (int r = 0; r < RECORDS; r++) {
        if (!(bits >> r & 1)) continue;
        int64_t t = now + (shared(r) ? 20 + random_ms(100) : 0), again = g.last[r] + (defend ? 250 : 1000);
        if (g.last[r] && t < again) t = again;
        if (!g.pending || t > g.due) g.due = t;
        g.pending |= 1u << r;
    }
}

/* ---- names that are taken ------------------------------------------------------------------- */

static void start_probing(int wait) {
    g.live = g.step = 0;
    g.pending = 0;
    g.next = tgc_mono_ms() + wait;
}

static void conflict(int instance, int host) {
    int64_t now = tgc_mono_ms();
    g.conflicts = now - g.conflict_at > 10000 ? 1 : g.conflicts + 1;
    g.conflict_at = now;
    if (!g.live) {                       /* someone answered our probe: another name */
        if (instance) g.instance_n = g.instance_n ? g.instance_n % 9999 + 1 : 2;
        if (host) g.host_n = g.host_n ? g.host_n % 9999 + 1 : 2;
        names();
        if (!g.renamed++) g.log('I', "bonjour: the name is taken on this network: using another");
    }
    start_probing(g.conflicts >= 15 ? 5000 : random_ms(250));
}

/* ---- reading: everything here comes from strangers ------------------------------------------ */

/* The name at *at, pointers followed, only ever backwards and a few of them. 0, or -1 when it is not one. */
static int read_name(const uint8_t *p, size_t n, size_t *at, name *o) {
    size_t i = *at, from = i, end = 0;
    int jumps = 0;
    o->n = 0;
    for (;;) {
        if (i >= n) return -1;
        size_t c = p[i];
        if (c >= 0xc0) {
            if (i + 1 >= n || ++jumps > JUMPS) return -1;
            size_t to = (c & 0x3f) << 8 | p[i + 1];
            if (!end) end = i + 2;
            if (to >= from) return -1;
            i = from = to;
            continue;
        }
        if (c > LABEL || c + 1 > n - i || (size_t)o->n + c + 1 > NAME) return -1;
        memcpy(o->b + o->n, p + i, c + 1);
        o->n += (int)c + 1;
        i += c + 1;
        if (!c) break;
    }
    *at = end ? end : i;
    return 0;
}

/* A question, or with `whole` a record, at *at */
static int read_record(const uint8_t *p, size_t n, size_t *at, int whole, record *r) {
    memset(r, 0, sizeof *r);
    if (read_name(p, n, at, &r->owner) < 0 || n - *at < (whole ? 10u : 4u)) return -1;
    const uint8_t *q = p + *at;
    r->type = q[0] << 8 | q[1];
    r->class = q[2] << 8 | q[3];
    *at += 4;
    if (!whole) return 0;
    r->ttl = (uint32_t)q[4] << 24 | (uint32_t)q[5] << 16 | (uint32_t)q[6] << 8 | q[7];
    r->len = (size_t)(q[8] << 8 | q[9]);
    *at += 6;
    if (r->len > n - *at) return -1;
    r->data = p;
    r->at = *at;
    *at += r->len;
    return 0;
}

/* A record's data with its name (PTR, SRV) written out, as ours are; -1 when it is not that type's */
static int read_data(const record *r, out *o) {
    size_t head = r->type == T_SRV ? 6 : 0, at = r->at + head;
    name target;
    memset(o, 0, sizeof *o);
    if (r->type != T_SRV && r->type != T_PTR) { put(o, r->data + r->at, r->len); return o->full ? -1 : 0; }
    if (r->len < head || read_name(r->data, r->at + r->len, &at, &target) < 0 || at != r->at + r->len) return -1;
    put(o, r->data + r->at, head);
    put_name(o, &target);
    return o->full ? -1 : 0;
}

static void our_data(int r, out *o) {
    memset(o, 0, sizeof *o);
    put_data(o, r);
}

/* Is it our record r, with the same data? */
static int is_ours(const record *x, int r) {
    out a, b;
    if (x->type != type_of(r) || (x->class & ~C_TOP) != C_IN || !same_name(&x->owner, owner(r)) || read_data(x, &a) < 0) return 0;
    our_data(r, &b);
    if (a.n != b.n) return 0;
    if (r == R_A || r == R_TXT) return !memcmp(a.b, b.b, a.n);
    size_t head = r == R_SRV ? 6 : 0;
    name m = { .n = (int)(a.n - head) }, n = { .n = m.n };
    memcpy(m.b, a.b + head, (size_t)m.n);
    memcpy(n.b, b.b + head, (size_t)n.n);
    return !memcmp(a.b, b.b, head) && same_name(&m, &n);
}

typedef struct packet { const uint8_t *p; size_t n; int count[4]; } packet;   /* questions, answers, authority, additional */

/* Reads the next question or record. Starts with *at, *sec and *i 0; 1 while there is one, 0 at the end, -1 malformed. */
static int next_record(const packet *k, size_t *at, int *sec, int *i, record *r) {
    if (!*at) *at = 12;
    while (*sec < 4 && *i == k->count[*sec]) { ++*sec; *i = 0; }
    if (*sec == 4) return 0;
    ++*i;
    return read_record(k->p, k->n, at, *sec > 0, r) < 0 ? -1 : 1;
}

static unsigned asked(const record *q) {
    unsigned bits = 0;
    int class = q->class & ~C_TOP;
    if (class != C_IN && class != C_ANY) return 0;
    for (int r = 0; r < RECORDS; r++)
        if ((q->type == type_of(r) || q->type == T_ANY) && same_name(&q->owner, owner(r))) bits |= 1u << r;
    return bits;
}

typedef struct rival { int type; out data; } rival;

static int later(const rival *a, const rival *b) {
    if (a->type != b->type) return a->type - b->type;
    size_t n = a->data.n < b->data.n ? a->data.n : b->data.n;
    int c = memcmp(a->data.b, b->data.b, n);
    return c ? c : a->data.n < b->data.n ? -1 : a->data.n > b->data.n;
}

/* Someone probes for our name while we do: the one whose records are later keeps it (RFC 6762, 8.2). 1 when that is not us. */
static int outbid(const packet *k, const name *n) {
    rival theirs[RIVALS], own[2], t;
    int have = 0, mine = 0, sec = 0, i = 0;
    size_t at = 0;
    record r;
    while (next_record(k, &at, &sec, &i, &r) > 0) {
        if (sec != 2 || have == RIVALS || (r.class & ~C_TOP) != C_IN || !same_name(&r.owner, n) || read_data(&r, &t.data) < 0) continue;
        t.type = r.type;
        int j = have++;
        for (; j && later(&theirs[j - 1], &t) > 0; j--) theirs[j] = theirs[j - 1];
        theirs[j] = t;
    }
    if (!have) return 0;
    for (int x = R_TXT; x >= 0; x--)      /* in the order of their types: TXT, SRV */
        if (n == &g.instance && (x == R_TXT || x == R_SRV)) { own[mine].type = type_of(x); our_data(x, &own[mine++].data); }
    if (n == &g.host) { own[0].type = T_A; our_data(R_A, &own[0].data); mine = 1; }
    for (int x = 0; x < mine && x < have; x++) {
        int c = later(&own[x], &theirs[x]);
        if (c) return c < 0;
    }
    return mine < have;
}

static void query(const packet *k, const struct sockaddr_in *from, unsigned id) {
    int sec = 0, i = 0, legacy = from->sin_port != htons(TG_MDNS_PORT);
    size_t at = 0;
    record r, question;
    unsigned one = 0, all = 0, known = 0;
    if (!g.live) {
        if (g.step && k->count[2] && (outbid(k, &g.instance) || outbid(k, &g.host))) start_probing(1000);
        return;
    }
    if (legacy && k->count[0] != 1) return;
    memset(&question, 0, sizeof question);
    while (next_record(k, &at, &sec, &i, &r) > 0) {
        if (!sec) {
            unsigned bits = asked(&r);
            if (legacy || r.class & C_TOP) one |= bits;
            else all |= bits;
            question = r;
        } else if (sec == 1)             /* what it knows already; more of it in a next packet (the TC bit) is not waited for */
            for (int x = 0; x < RECORDS; x++) if (r.ttl >= ttl_of(x) / 2 && is_ours(&r, x)) known |= 1u << x;
    }
    if (legacy) { if (one) unicast(one, from, &question, id); return; }
    one &= ~known;
    all &= ~known;
    /* a record nobody else heard for a quarter of its life is for everyone (RFC 6762, 5.4) */
    for (int x = 0; x < RECORDS; x++)
        if (one >> x & 1 && (!g.last[x] || tgc_mono_ms() - g.last[x] > (int64_t)ttl_of(x) * 250)) all |= 1u << x;
    one &= ~all;
    if (one) unicast(one, from, NULL, 0);
    if (all) schedule(all, k->count[2] > 0);
}

/* Others' records under our names. Before the names are ours any is an answer to our probe; after, one of our
 * types with other data means that two of us have the name, so we ask again. */
static void response(const packet *k) {
    int sec = 0, i = 0, instance = 0, host = 0;
    size_t at = 0;
    record r;
    if (!g.live && !g.step) return;
    while (next_record(k, &at, &sec, &i, &r) > 0) {
        if (!sec || !r.ttl || (r.class & ~C_TOP) != C_IN) continue;
        int in = same_name(&r.owner, &g.instance), ho = same_name(&r.owner, &g.host);
        if ((!in && !ho) || is_ours(&r, R_SRV) || is_ours(&r, R_TXT) || is_ours(&r, R_A)) continue;
        if (g.live && !(in && (r.type == T_SRV || r.type == T_TXT)) && !(ho && r.type == T_A)) continue;
        instance |= in;
        host |= ho;
    }
    if (instance || host) conflict(instance, host);
}

static void packet_in(const uint8_t *p, size_t n, const struct sockaddr_in *from) {
    if (n < 12) return;
    unsigned id = (unsigned)(p[0] << 8 | p[1]), flags = (unsigned)(p[2] << 8 | p[3]);
    packet k = { .p = p, .n = n };
    for (int i = 0; i < 4; i++) k.count[i] = p[4 + 2 * i] << 8 | p[5 + 2 * i];
    if (flags & 0x780f) return;          /* another opcode, or an error */
    int sec = 0, i = 0, ok;
    size_t at = 0;
    record r;
    while ((ok = next_record(&k, &at, &sec, &i, &r)) > 0) {}
    if (ok < 0) return;                  /* all of it is well-formed, or none of it counts */
    if (!(flags & 0x8000)) query(&k, from, id);
    else if (from->sin_port == htons(TG_MDNS_PORT)) response(&k);
}

static void receive(void) {
    static uint8_t b[PACKET_IN];
    for (int i = 0; i < BATCH && g.fd >= 0; i++) {
        struct sockaddr_in from;
        union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(struct in_pktinfo))]; } c;
        struct iovec io = { .iov_base = b, .iov_len = sizeof b };
        struct msghdr m = { .msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &io, .msg_iovlen = 1, .msg_control = &c, .msg_controllen = sizeof c };
        memset(&from, 0, sizeof from);
        ssize_t n = recvmsg(g.fd, &m, MSG_DONTWAIT);
        if (n < 0) return;
        struct in_pktinfo info = { 0 };
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        if (h && h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO) memcpy(&info, CMSG_DATA(h), sizeof info);
        if (m.msg_flags & MSG_TRUNC || from.sin_family != AF_INET || info.ipi_ifindex != (int)g.ifindex ||
            (info.ipi_addr.s_addr != g.addr.s_addr && info.ipi_addr.s_addr != group()->sin_addr.s_addr) ||
            ((from.sin_addr.s_addr ^ g.addr.s_addr) & g.mask.s_addr)) continue;   /* only this link's own network */
        packet_in(b, (size_t)n, &from);
    }
}

/* ---- start, run, stop ----------------------------------------------------------------------- */

/* The goggles' id for the phones' lists: random, made once. 0, or -1 with errno. */
static int own_id(char id[ID + 1]) {
    char p[TGC_PATH_MAX], b[ID + 2];
    uint8_t r[ID / 2];
    tgc_join(p, sizeof p, TG_PATH_STATE, TG_FILE_LINK_ID);
    if (tgc_read(p, b, sizeof b) == ID + 1 && strspn(b, "0123456789abcdef") == ID) { memcpy(id, b, ID); id[ID] = 0; return 0; }
    if (link_random(r, sizeof r) < 0) return -1;
    for (int i = 0; i < ID / 2; i++) snprintf(b + 2 * i, 3, "%02x", r[i]);
    memcpy(id, b, ID + 1);
    b[ID] = '\n';
    return tgc_write_atomic(p, b, ID + 1, 0600);
}

static int interface_of(struct in_addr addr, struct in_addr *mask) {
    struct ifaddrs *all, *i;
    int index = 0;
    if (getifaddrs(&all) < 0) return 0;
    for (i = all; i && !index; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !i->ifa_netmask ||
            ((struct sockaddr_in *)(void *)i->ifa_addr)->sin_addr.s_addr != addr.s_addr) continue;
        *mask = ((struct sockaddr_in *)(void *)i->ifa_netmask)->sin_addr;
        index = (int)if_nametoindex(i->ifa_name);
    }
    freeifaddrs(all);
    if (!index) errno = EADDRNOTAVAIL;
    return index;
}

static int open_socket(struct in_addr addr, int index) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(TG_MDNS_PORT) };
    struct ip_mreqn m = { .imr_multiaddr = group()->sin_addr, .imr_address = addr, .imr_ifindex = index };
    int on = 1, off = 0, ttl = 255, fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) == 0 && bind(fd, (struct sockaddr *)&a, sizeof a) == 0 &&
        setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) == 0 && setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m) == 0 &&
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &m, sizeof m) == 0 && setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &off, sizeof off) == 0 &&
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl) == 0 && setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) == 0) return fd;
    int e = errno;
    close(fd);
    errno = e;
    return -1;
}

void mdns_start(struct in_addr addr, mdns_log log) {
    static int said;
    char id[ID + 1];
    struct in_addr mask = { 0 };
    mdns_stop();
    int index = own_id(id) < 0 ? 0 : interface_of(addr, &mask), fd = index ? open_socket(addr, index) : -1;
    if (fd < 0) {
        if (!said++) log('W', "bonjour: phones have to be told the address: %s", strerror(errno));
        return;
    }
    said = 0;
    memset(&g, 0, sizeof g);
    g.fd = fd;
    g.ifindex = (unsigned)index;
    g.addr = addr;
    g.mask = mask;
    g.log = log;
    memcpy(g.id, id, sizeof g.id);
    names();
    start_probing(random_ms(250));
}

int mdns_fd(void) { return g.fd; }

int mdns_wait_ms(int max) {
    if (g.fd < 0) return max;
    int64_t now = tgc_mono_ms(), left = max;
    if (g.next && g.next - now < left) left = g.next - now;
    if (g.pending && g.due - now < left) left = g.due - now;
    return left < 0 ? 0 : (int)left;
}

void mdns_run(void) {
    if (g.fd < 0) return;
    receive();
    int64_t now = tgc_mono_ms();
    if (g.pending && now >= g.due) {
        unsigned bits = g.pending;
        g.pending = 0;
        multicast(bits, 0);
    }
    if (!g.next || now < g.next) return;
    if (!g.live && g.step < 3) {
        probe();
        g.step++;
        g.next = now + 250;
        return;
    }
    if (!g.live) { g.live = 1; g.step = 0; }
    multicast(OURS, 0);
    g.next = ++g.step < 2 ? now + 1000 : 0;
}

void mdns_stop(void) {
    if (g.fd < 0) return;
    if (g.live) multicast(OURS, 1);
    close(g.fd);
    g.fd = -1;
}
