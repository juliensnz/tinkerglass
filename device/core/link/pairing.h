// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * The phones that may use core.link over the network: the code the console shows to pair one
 * (run/link/pair), and a key per paired phone (state/link.keys). Used by core.link and the console.
 */
#ifndef LINK_PAIRING_H
#define LINK_PAIRING_H

#include <stddef.h>
#include <stdint.h>

#define PAIR_CODE 4                      /* digits: enough, as each try takes the goggles' answer (pake.h) */
#define PAIR_ID 8
#define PAIR_KEY 32
#define PAIR_NAME 41

typedef struct pair_phone {
    uint8_t id[PAIR_ID], key[PAIR_KEY];
    char name[PAIR_NAME];
} pair_phone;

/* A new code, valid for limits.link_pair_ms; an earlier one ends. 0, or -1 with errno. */
int pair_start(char code[PAIR_CODE + 1]);
/* The code a phone may pair with now; 1, or 0 when there is none. */
int pair_code(char code[PAIR_CODE + 1]);
/* Cancel and collect the result: 1 on storage failure, 0 otherwise, -1 if cancellation failed. */
int pair_stop(void);
/* Hold the returned fd across code checks and updates. Close it to unlock. */
int pair_lock(void);
int pair_stop_locked(void);

/* The paired phones, at most limits.link_keys_max; count or -1 on read failure. out may be NULL. */
int pair_phones(pair_phone *out);
/* With pair_lock held, consume the code and remember a phone under a new id and key. 0, or -1 with errno (ENOSPC: there are too many). */
int pair_add(const char *name, pair_phone *out);
int pair_forget_all(void);

#endif
