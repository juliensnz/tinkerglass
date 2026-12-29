// SPDX-License-Identifier: AGPL-3.0-or-later
/* pairing.c on files under $TG_ROOT: each argument is a step of core.settings or core.link, its result a line. */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "pairing.h"

int main(int argc, char **argv) {
    uint8_t hash[PAIR_HASH] = { 1 };
    for (int i = 1; i < argc; i++) {
        const char *s = argv[i];
        int r = 0;
        errno = 0;
        if (!strcmp(s, "open")) r = pair_open();
        else if (!strcmp(s, "close")) pair_close();
        else if (!strcmp(s, "ask")) r = pair_ask("123456", "Phone");
        else if (!strcmp(s, "yes")) r = pair_answer("123456", 1);
        else if (!strcmp(s, "other")) r = pair_answer("654321", 1);
        else if (!strcmp(s, "commit")) r = pair_commit(hash, "Phone", "123456");
        else if (!strcmp(s, "forget")) r = pair_forget_all();
        else if (!strcmp(s, "done")) r = pair_done("123456");
        else if (!strcmp(s, "phones")) r = pair_phones(NULL);
        else return 2;
        printf("%s %d%s\n", s, r, r < 0 && errno == ECANCELED ? " canceled" : "");
    }
    return 0;
}
