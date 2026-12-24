// SPDX-License-Identifier: AGPL-3.0-or-later
/* Makes (or loads) the certificate of netcert.c under $TG_ROOT and prints its SHA-256: the tests' phones
 * get theirs from here too, as the goggles do. */
#include <stdio.h>

#include "netcert.h"

int main(void) {
    netcert c;
    if (netcert_load(&c) < 0) { fprintf(stderr, "netcert: no certificate\n"); return 1; }
    for (int i = 0; i < 32; i++) printf("%02x", c.hash[i]);
    printf("\n");
    return 0;
}
