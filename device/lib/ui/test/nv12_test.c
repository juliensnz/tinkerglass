// SPDX-License-Identifier: AGPL-3.0-or-later
/* nv12.h: the known colours, and the NEON rows byte for byte as the plain ones. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../nv12.h"

#define W 1938          /* no multiple of 16: the plain code does the rest */

static uint32_t a[W], b[W];
static uint8_t p[3][W + 1], n[3][W + 1];

static void same(void) {
    memset(p, 0xa5, sizeof p);
    memset(n, 0xa5, sizeof n);
    nv12_rows_plain(a, b, W, p[0], p[1], p[2]);
    nv12_rows(a, b, W, n[0], n[1], n[2]);
    assert(!memcmp(p, n, sizeof p));
}

int main(void) {
    static const struct { uint32_t rgb; uint8_t y, u, v; } known[] = {
        { 0xff000000, 16, 128, 128 }, { 0xffffffff, 235, 127, 128 }, { 0xffff0000, 63, 102, 240 }, { 0xff0000ff, 32, 240, 118 },
    };
    for (size_t k = 0; k < sizeof known / sizeof known[0]; k++) {
        for (int x = 0; x < W; x++) a[x] = b[x] = known[k].rgb;
        same();
        assert(n[0][0] == known[k].y && n[1][W - 1] == known[k].y && n[2][0] == known[k].u && n[2][1] == known[k].v);
    }
    uint32_t s = 1;
    for (int round = 0; round < 2000; round++) {
        for (int x = 0; x < W; x++) {
            s = s * 1664525u + 1013904223u;
            a[x] = s ^ s >> 15;
            s = s * 1664525u + 1013904223u;
            /* every other round only full and empty channels, where the sums are largest */
            b[x] = round & 1 ? (s >> 31 ? 0xff0000u : 0) | (s >> 30 & 1 ? 0xff00u : 0) | (s >> 29 & 1 ? 0xffu : 0) : s ^ s >> 15;
            if (round & 1) a[x] = b[x];
        }
        same();
    }
#ifdef __aarch64__
    puts("neon");
#else
    puts("plain only");
#endif
    return 0;
}
