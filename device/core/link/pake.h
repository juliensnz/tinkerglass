// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * CPace (draft-irtf-cfrg-cpace-14) on X25519, with SHA-256: both sides get the same key only when they
 * know the same code, and a recording tells nothing about it. Each run lets a stranger try one code, so a
 * short one is enough as long as wrong ones are counted.
 */
#ifndef LINK_PAKE_H
#define LINK_PAKE_H

#include <stddef.h>
#include <stdint.h>

#define PAKE_SHARE 32
#define PAKE_KEY 32

/* This side's secret and the share to send. `sid` is new each time and known to both. 0, or -1 with errno. */
int link_pake_start(const char *code, const uint8_t *sid, size_t sidlen, uint8_t secret[32], uint8_t share[PAKE_SHARE]);
/* The key, from the other side's share; `phone` and `goggles` are both shares. -1: a share no honest side sends. */
int link_pake_finish(const uint8_t secret[32], const uint8_t theirs[PAKE_SHARE], const uint8_t *sid, size_t sidlen,
                     const uint8_t phone[PAKE_SHARE], const uint8_t goggles[PAKE_SHARE], uint8_t key[PAKE_KEY]);

/* The parts, for the tests. x25519 returns -1 when the result is zero. */
int link_x25519(const uint8_t scalar[32], const uint8_t point[32], uint8_t out[32]);
void link_pake_map(const uint8_t u[32], uint8_t point[32]);
void link_pake_generator(const char *code, const uint8_t *sid, size_t sidlen, uint8_t point[32]);

#endif
