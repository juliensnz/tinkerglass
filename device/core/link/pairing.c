// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "pairing.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

#include "tgc.h"

#define LINE (2 * PAIR_HASH + 1 + PAIR_NAME + 1)
#define DONE (PAIR_DIGITS + 1 + 2 * PAIR_HASH + 2)   /* link_pair_done */

static char *data_file(char *p, size_t n, const char *f) { return tgc_join(p, n, TG_PATH_DATA, f); }
static char *run_file(char *p, size_t n, const char *f) { return tgc_join(p, n, TG_PATH_RUN, f); }

static int get_hex(const char *s, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int v = 0;
        for (int k = 0; k < 2; k++) {
            char c = s[2 * i + k];
            int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (d < 0) return -1;
            v = v << 4 | d;
        }
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void put_hex(const uint8_t *in, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", in[i]);
}

int pair_valid_name(const char *str, size_t n) {
    const unsigned char *s = (const unsigned char *)str;
    if (!n || n > TG_LIMIT_LINK_PHONE_NAME_MAX) return 0;
    for (size_t i = 0; i < n;) {
        unsigned char b = s[i];
        size_t k = b < 0x80 ? 0 : b >= 0xc2 && b <= 0xdf ? 1 : (b & 0xf0) == 0xe0 ? 2 : b >= 0xf0 && b <= 0xf4 ? 3 : 9;
        if (k == 9 || i + k >= n + (k == 0) || b < ' ' || b == 0x7f) return 0;
        if ((b == 0xe0 && s[i + 1] < 0xa0) || (b == 0xed && s[i + 1] > 0x9f) || (b == 0xf0 && s[i + 1] < 0x90) ||
            (b == 0xf4 && s[i + 1] > 0x8f)) return 0;
        for (size_t j = 1; j <= k; j++) if ((s[i + j] & 0xc0) != 0x80) return 0;
        i += k + 1;
    }
    return 1;
}

int pair_phones(pair_phone *out) {
    char p[TGC_PATH_MAX], b[LINE * TG_LIMIT_LINK_PHONES_MAX + 1], *save = NULL;
    data_file(p, sizeof p, TG_FILE_LINK_PHONES);
    if (tgc_read(p, b, sizeof b) < 0) return errno == ENOENT ? 0 : -1;
    int n = 0;
    for (char *l = strtok_r(b, "\n", &save); l && n < TG_LIMIT_LINK_PHONES_MAX; l = strtok_r(NULL, "\n", &save)) {
        pair_phone x;
        if (strlen(l) < 2 * PAIR_HASH + 2 || l[2 * PAIR_HASH] != ' ' || get_hex(l, x.hash, PAIR_HASH) < 0) continue;
        const char *name = l + 2 * PAIR_HASH + 1;
        if (!pair_valid_name(name, strlen(name))) continue;
        snprintf(x.name, sizeof x.name, "%s", name);
        if (out) out[n] = x;
        n++;
    }
    return n;
}

int pair_known(const uint8_t hash[PAIR_HASH], pair_phone *out) {
    pair_phone all[TG_LIMIT_LINK_PHONES_MAX];
    int n = pair_phones(all);
    for (int i = 0; i < n; i++)
        if (!memcmp(all[i].hash, hash, PAIR_HASH)) { if (out) *out = all[i]; return 1; }
    return n < 0 ? -1 : 0;
}

/* Storing a phone, forgetting all and closing the window take this lock: once one of the last two returned,
 * no yes given before it can store a phone. */
static int lock_phones(void) {
    char p[TGC_PATH_MAX];
    int fd = open(run_file(p, sizeof p, TG_FILE_LINK_PHONES_LOCK), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd >= 0 && flock(fd, LOCK_EX) < 0) { close(fd); return -1; }
    return fd;
}

static void close_window(void) {
    char p[TGC_PATH_MAX];
    unlink(run_file(p, sizeof p, TG_FILE_LINK_PAIR));
    pair_ask_clear();
}

int pair_commit(const uint8_t hash[PAIR_HASH], const char *name, const char digits[PAIR_DIGITS + 1]) {
    if (!pair_valid_name(name, strlen(name))) { errno = EINVAL; return -1; }
    int lk = lock_phones();
    if (lk < 0) return -1;
    pair_phone all[TG_LIMIT_LINK_PHONES_MAX];
    int n = 0, rc = -1, i = 0;
    if (!pair_is_open() || pair_answered(digits) != 1) { errno = ECANCELED; goto out; }
    if ((n = pair_phones(all)) < 0) goto out;
    while (i < n && memcmp(all[i].hash, hash, PAIR_HASH)) i++;
    if (i == n && n == TG_LIMIT_LINK_PHONES_MAX) { errno = ENOSPC; goto out; }
    if (i == n) n++;
    memcpy(all[i].hash, hash, PAIR_HASH);
    snprintf(all[i].name, sizeof all[i].name, "%s", name);
    char p[TGC_PATH_MAX], b[LINE * TG_LIMIT_LINK_PHONES_MAX + 1];
    size_t len = 0;
    for (int k = 0; k < n; k++) {
        put_hex(all[k].hash, PAIR_HASH, b + len);
        len += 2 * PAIR_HASH;
        len += (size_t)snprintf(b + len, sizeof b - len, " %s\n", all[k].name);
    }
    /* the result first, so that no phone is stored that the page calls not paired; pair_done looks for the phone too */
    char done[TGC_PATH_MAX], hex[2 * PAIR_HASH + 1], result[DONE];
    put_hex(hash, PAIR_HASH, hex);
    snprintf(result, sizeof result, "%s\t%s\n", digits, hex);
    if (tgc_write_str(run_file(done, sizeof done, TG_FILE_LINK_PAIR_DONE), result) < 0) goto out;
    rc = tgc_write_atomic(data_file(p, sizeof p, TG_FILE_LINK_PHONES), b, len, 0600);
    if (rc == 0) close_window();         /* one phone per opening */
    else { int why = errno; unlink(done); errno = why; }
out:;
    int e = errno;
    close(lk);
    errno = e;
    return rc;
}

int pair_forget_all(void) {
    int lk = lock_phones();
    if (lk < 0) return -1;
    close_window();
    char p[TGC_PATH_MAX];
    int rc = unlink(data_file(p, sizeof p, TG_FILE_LINK_PHONES)) < 0 && errno != ENOENT ? -1 : 0;
    *strrchr(p, '/') = 0;
    if (rc == 0 && tgc_fsync_dir(p) < 0) rc = -1;
    close(lk);
    return rc;
}

/* ---- the window ------------------------------------------------------------------------------ */

int pair_open(void) {
    char p[TGC_PATH_MAX], b[32];
    pair_ask_clear();
    unlink(run_file(p, sizeof p, TG_FILE_LINK_PAIR_DONE));
    snprintf(b, sizeof b, "%lld\n", (long long)(tgc_mono_ms() + TG_LIMIT_LINK_PAIR_MS));
    return tgc_write_str(run_file(p, sizeof p, TG_FILE_LINK_PAIR), b);
}

void pair_close(void) {
    int lk = lock_phones();
    close_window();
    if (lk >= 0) close(lk);
}

/* The end is in this boot's monotonic time, so an earlier boot's file does not open anything. */
int pair_is_open(void) {
    char p[TGC_PATH_MAX];
    long long until = tgc_read_long(run_file(p, sizeof p, TG_FILE_LINK_PAIR), 0), left = until - (long long)tgc_mono_ms();
    return left > 0 && left <= TG_LIMIT_LINK_PAIR_MS;
}

static int valid_digits(const char *d) { return strlen(d) == PAIR_DIGITS && strspn(d, "0123456789") == PAIR_DIGITS; }

int pair_ask(const char digits[PAIR_DIGITS + 1], const char *name) {
    char p[TGC_PATH_MAX], b[PAIR_DIGITS + PAIR_NAME + 4];
    unlink(run_file(p, sizeof p, TG_FILE_LINK_PAIR_ANSWER));
    snprintf(b, sizeof b, "%s\t%s\n", digits, name);
    return tgc_write_str(run_file(p, sizeof p, TG_FILE_LINK_PAIR_ASK), b);
}

int pair_asked(char digits[PAIR_DIGITS + 1], char name[PAIR_NAME]) {
    char p[TGC_PATH_MAX], b[PAIR_DIGITS + PAIR_NAME + 4];
    if (tgc_read(run_file(p, sizeof p, TG_FILE_LINK_PAIR_ASK), b, sizeof b) <= PAIR_DIGITS + 1 || b[PAIR_DIGITS] != '\t') return 0;
    b[strcspn(b, "\n")] = 0;
    b[PAIR_DIGITS] = 0;
    const char *n = b + PAIR_DIGITS + 1;
    if (!valid_digits(b) || !pair_valid_name(n, strlen(n))) return 0;
    snprintf(digits, PAIR_DIGITS + 1, "%s", b);
    snprintf(name, PAIR_NAME, "%s", n);
    return 1;
}

int pair_answer(const char digits[PAIR_DIGITS + 1], int yes) {
    char p[TGC_PATH_MAX], b[16];
    snprintf(b, sizeof b, "%s %s\n", yes ? "yes" : "no", digits);
    return tgc_write_str(run_file(p, sizeof p, TG_FILE_LINK_PAIR_ANSWER), b);
}

int pair_answered(const char digits[PAIR_DIGITS + 1]) {
    char p[TGC_PATH_MAX], b[16], word[4], d[PAIR_DIGITS + 2];
    if (tgc_read(run_file(p, sizeof p, TG_FILE_LINK_PAIR_ANSWER), b, sizeof b) <= 0 || sscanf(b, "%3s %7s", word, d) != 2 ||
        strcmp(d, digits)) return -1;
    return !strcmp(word, "yes") ? 1 : !strcmp(word, "no") ? 0 : -1;
}

void pair_ask_clear(void) {
    char p[TGC_PATH_MAX];
    unlink(run_file(p, sizeof p, TG_FILE_LINK_PAIR_ASK));
    unlink(run_file(p, sizeof p, TG_FILE_LINK_PAIR_ANSWER));
}

int pair_done(const char digits[PAIR_DIGITS + 1]) {
    char p[TGC_PATH_MAX], b[DONE];
    uint8_t hash[PAIR_HASH];
    return tgc_read(run_file(p, sizeof p, TG_FILE_LINK_PAIR_DONE), b, sizeof b) == DONE - 1 && b[PAIR_DIGITS] == '\t' &&
           !memcmp(b, digits, PAIR_DIGITS) && get_hex(b + PAIR_DIGITS + 1, hash, PAIR_HASH) == 0 && pair_known(hash, NULL) == 1;
}
