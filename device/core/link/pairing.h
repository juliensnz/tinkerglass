// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * Paired phones and the pairing window, shared by core.link (which serves phones) and core.settings
 * (which opens the window and answers on the goggles). Files and formats: contract/device.json, $link_net.
 */
#ifndef LINK_PAIRING_H
#define LINK_PAIRING_H

#include <stddef.h>
#include <stdint.h>

#include "tg_contract.h"

#define PAIR_HASH 32
#define PAIR_NAME (TG_LIMIT_LINK_PHONE_NAME_MAX + 1)
#define PAIR_DIGITS 6

typedef struct pair_phone {
    uint8_t hash[PAIR_HASH];             /* SHA-256 of its certificate: what it proves in TLS */
    char name[PAIR_NAME];
} pair_phone;

/* The paired phones into out (may be NULL); their count, or -1 when the file exists but cannot be read. */
int pair_phones(pair_phone *out);
/* 1 and *out when this certificate is paired, 0 when not, -1 on a read error. */
int pair_known(const uint8_t hash[PAIR_HASH], pair_phone *out);
/* Stores the phone the wearer said yes to (or renames one with the same certificate) and closes the window.
 * -1 with ECANCELED when the yes no longer stands (the window closed or the phones were forgotten since),
 * with ENOSPC when too many are paired. */
int pair_commit(const uint8_t hash[PAIR_HASH], const char *name, const char digits[PAIR_DIGITS + 1]);
/* Also closes the window. 0 once the phones are gone for good, also after a power loss. */
int pair_forget_all(void);

/* core.settings: the window, while its page is open; ends by itself after limits.link_pair_ms. */
int pair_open(void);
void pair_close(void);
int pair_is_open(void);

/* core.link asks, core.settings shows it and answers. */
int pair_ask(const char digits[PAIR_DIGITS + 1], const char *name);
int pair_asked(char digits[PAIR_DIGITS + 1], char name[PAIR_NAME]);
int pair_answer(const char digits[PAIR_DIGITS + 1], int yes);
/* 1 yes, 0 no, -1 not answered (yet) for these digits */
int pair_answered(const char digits[PAIR_DIGITS + 1]);
void pair_ask_clear(void);
/* core.settings: whether the phone that showed these digits was stored since the window opened, and still is */
int pair_done(const char digits[PAIR_DIGITS + 1]);

/* valid UTF-8, no control characters, 1 to TG_LIMIT_LINK_PHONE_NAME_MAX bytes: it is drawn and stored */
int pair_valid_name(const char *s, size_t n);

#endif
