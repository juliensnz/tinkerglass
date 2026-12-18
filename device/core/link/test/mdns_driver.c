// SPDX-License-Identifier: AGPL-3.0-or-later
/* Feeds the Bonjour responder's parser malformed packets: <count> <seed>. Run it under ASan and UBSan. */
#include "../mdns.c"

#include <stdlib.h>

static uint32_t g_seed;
static uint32_t rnd(uint32_t below) {
    g_seed ^= g_seed << 13; g_seed ^= g_seed >> 17; g_seed ^= g_seed << 5;
    return g_seed % below;
}
static void quiet(char level, const char *fmt, ...) { (void)level; (void)fmt; }

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 1;
    g_seed = argc > 2 ? (uint32_t)atoi(argv[2]) | 1 : 1;
    struct sockaddr_in from = { .sin_family = AF_INET, .sin_port = htons(5353) }, other = from;
    other.sin_port = htons(40000);
    long conflicts = 0, live = 0;
    for (int i = 0; i < n; i++) {
        memset(&g, 0, sizeof g);
        g.fd = -1;
        g.log = quiet;
        memcpy(g.id, "0123456789abcdef", ID);
        g.addr.s_addr = htonl(0x7f000001);
        g.live = (int)rnd(2);
        g.step = 1;
        names();
        /* a packet about our names, then damaged */
        out o;
        int q = (int)rnd(4), rec[3] = { (int)rnd(4), (int)rnd(4), (int)rnd(4) };
        header(&o, rnd(65536), rnd(2) ? 0x8400 : 0, (unsigned)q, (unsigned)rec[0], (unsigned)rec[1], (unsigned)rec[2]);
        for (int k = 0; k < q; k++) {
            int r = (int)rnd(RECORDS);
            if (rnd(3)) put_name(&o, owner(r)); else put16(&o, 0xc000 | rnd(64));
            put16(&o, rnd(2) ? (unsigned)type_of(r) : T_ANY);
            put16(&o, C_IN | (rnd(2) ? C_TOP : 0));
        }
        for (int k = rec[0] + rec[1] + rec[2]; k; k--) put_record(&o, (int)rnd(RECORDS), (int)rnd(2), rnd(2) ? 4500 : 0);
        size_t len = rnd(4) ? o.n : rnd((uint32_t)o.n + 1);
        for (uint32_t k = rnd(6); k; k--) if (len) o.b[rnd((uint32_t)len)] = (uint8_t)(rnd(3) ? rnd(256) : 0xc0 | rnd(2));
        uint8_t *exact = malloc(len + !len);       /* its end is the buffer's: a read beyond it is seen */
        if (!rnd(8)) for (size_t k = 0; k < len; k++) exact[k] = (uint8_t)rnd(256);
        else memcpy(exact, o.b, len);
        packet_in(exact, len, rnd(4) ? &from : &other);
        free(exact);
        conflicts += g.conflicts;
        live += g.pending != 0;
        if (g.instance.n > NAME || g.host.n > NAME || g.instance_n > 9999) return 1;
    }
    printf("conflicts %ld answers %ld\n", conflicts, live);
    return 0;
}
