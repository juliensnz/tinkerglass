// SPDX-License-Identifier: AGPL-3.0-or-later
#include "pairing.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "crypto.h"
#include "tgc.h"

static const char ALPHABET[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";   /* without I, O, 0 and 1 */

int pair_start(char code[PAIR_CODE + 1]) {
    uint8_t r[PAIR_CODE];
    if (link_random(r, sizeof r) < 0) return -1;
    for (int i = 0; i < PAIR_CODE; i++) code[i] = ALPHABET[r[i] & 31];
    code[PAIR_CODE] = 0;
    char p[TGC_PATH_MAX], b[64];
    tgc_join(p, sizeof p, TG_PATH_RUN, TG_FILE_LINK_PAIR);
    int n = snprintf(b, sizeof b, "%s %lld\n", code, (long long)tgc_mono_ms() + TG_LIMIT_LINK_PAIR_MS);
    return tgc_write_atomic(p, b, (size_t)n, 0600);
}

int pair_code(char code[PAIR_CODE + 1]) {
    char p[TGC_PATH_MAX], b[64];
    long long until = 0;
    tgc_join(p, sizeof p, TG_PATH_RUN, TG_FILE_LINK_PAIR);
    if (tgc_read(p, b, sizeof b) <= 0 || sscanf(b, "%8s %lld", code, &until) != 2 || strlen(code) != PAIR_CODE) return 0;
    long long left = until - (long long)tgc_mono_ms();
    return left > 0 && left <= TG_LIMIT_LINK_PAIR_MS;
}

void pair_stop(void) {
    char p[TGC_PATH_MAX];
    tgc_join(p, sizeof p, TG_PATH_RUN, TG_FILE_LINK_PAIR);
    unlink(p);
}

static void put_hex(char *out, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", b[i]);
}

static int get_hex(const char *s, uint8_t *out, size_t n) {
    if (strlen(s) != 2 * n || strspn(s, "0123456789abcdef") != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    return 0;
}

#define LINE (2 * PAIR_ID + 2 * PAIR_KEY + PAIR_NAME + 8)

/* a line per phone: <id> <key> <name>; lines that are not are no phone */
int pair_phones(pair_phone *out) {
    char p[TGC_PATH_MAX], b[LINE * TG_LIMIT_LINK_KEYS_MAX + 1], *save = NULL;
    tgc_join(p, sizeof p, TG_PATH_STATE, TG_FILE_LINK_KEYS);
    if (tgc_read(p, b, sizeof b) <= 0) return 0;
    int n = 0;
    for (char *l = strtok_r(b, "\n", &save); l && n < TG_LIMIT_LINK_KEYS_MAX; l = strtok_r(NULL, "\n", &save)) {
        pair_phone x;
        char *id = strsep(&l, " "), *key = l ? strsep(&l, " ") : NULL;
        if (!key || !l || get_hex(id, x.id, PAIR_ID) < 0 || get_hex(key, x.key, PAIR_KEY) < 0) continue;
        snprintf(x.name, sizeof x.name, "%s", l);
        if (out) out[n] = x;
        n++;
    }
    return n;
}

int pair_add(const char *name, pair_phone *out) {
    pair_phone all[TG_LIMIT_LINK_KEYS_MAX];
    int n = pair_phones(all);
    if (n == TG_LIMIT_LINK_KEYS_MAX) { errno = ENOSPC; return -1; }
    pair_phone *x = &all[n++];
    memset(x, 0, sizeof *x);
    if (link_random(x->id, PAIR_ID) < 0 || link_random(x->key, PAIR_KEY) < 0) return -1;
    snprintf(x->name, sizeof x->name, "%s", name);
    char p[TGC_PATH_MAX], b[LINE * TG_LIMIT_LINK_KEYS_MAX + 1];
    size_t len = 0;
    for (int i = 0; i < n; i++) {
        char id[2 * PAIR_ID + 1], key[2 * PAIR_KEY + 1];
        put_hex(id, all[i].id, PAIR_ID);
        put_hex(key, all[i].key, PAIR_KEY);
        len += (size_t)snprintf(b + len, sizeof b - len, "%s %s %s\n", id, key, all[i].name);
    }
    tgc_join(p, sizeof p, TG_PATH_STATE, TG_FILE_LINK_KEYS);
    if (tgc_write_atomic(p, b, len, 0600) < 0) return -1;
    *out = *x;
    return 0;
}

int pair_forget_all(void) {
    char p[TGC_PATH_MAX];
    tgc_join(p, sizeof p, TG_PATH_STATE, TG_FILE_LINK_KEYS);
    return unlink(p) < 0 && errno != ENOENT ? -1 : 0;
}
