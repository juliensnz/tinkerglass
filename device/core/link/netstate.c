// SPDX-License-Identifier: AGPL-3.0-or-later
#include "netstate.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "tgc.h"

static int state_value(const char *text, const char *key, char *out, size_t n) {
    size_t kl = strlen(key);
    for (const char *l = text; l && *l; l = strchr(l, '\n'), l = l ? l + 1 : NULL) {
        if (strncmp(l, key, kl) || l[kl] != '=') continue;
        snprintf(out, n, "%.*s", (int)strcspn(l + kl + 1, "\r\n"), l + kl + 1);
        return 1;
    }
    return 0;
}

/* Is the Network mod's holder the process its state names? (pid, name and start time: the mod's README,
 * "State file") */
static int holder_alive(const char *pid, const char *start) {
    char p[64], b[1024];
    if (!*pid || pid[strspn(pid, "0123456789")]) return 0;
    snprintf(p, sizeof p, "/proc/%.12s/stat", pid);
    FILE *f = fopen(p, "re");
    if (!f) return 0;
    size_t n = fread(b, 1, sizeof b - 1, f);
    fclose(f);
    b[n] = 0;
    const char *name = strchr(b, '('), *s = strrchr(b, ')');
    if (!name || !s || s - name != 8 || strncmp(name, "(network", 8) || s[1] != ' ' || s[2] == 'Z') return 0;
    s += 2;                              /* field 3; the start time is field 22 */
    for (int i = 3; i < 22 && s; i++) { s = strchr(s, ' '); if (s) s++; }
    size_t l = s ? strcspn(s, " ") : 0;
    return l && l == strlen(start) && !strncmp(s, start, l);
}

int net_link_read(net_link *out) {
    char p[TGC_PATH_MAX], b[2048], state[16], mode[16], pid[16], start[32];
    memset(out, 0, sizeof *out);
    char rel[64];
    snprintf(rel, sizeof rel, "%s/%s", TG_NETWORK_MOD, TG_FILE_NETWORK_STATE);
    tgc_join(p, sizeof p, TG_PATH_RUN, rel);
    if (tgc_read(p, b, sizeof b) <= 0) return 0;
    net_link l = { 0 };
    if (!state_value(b, "state", state, sizeof state) || strcmp(state, "up") || !state_value(b, "pid", pid, sizeof pid) ||
        !state_value(b, "start", start, sizeof start) || !state_value(b, "address", l.address, sizeof l.address) ||
        inet_pton(AF_INET, l.address, &l.addr) != 1 || !holder_alive(pid, start)) return 0;
    l.hotspot = state_value(b, "mode", mode, sizeof mode) && !strcmp(mode, "hotspot");
    state_value(b, "ssid", l.ssid, sizeof l.ssid);
    *out = l;
    return 1;
}
