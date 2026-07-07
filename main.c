/*
 * main.c - MRNG command-line interface.
 *
 * Usage:
 *   mrng [-n BYTES] [-x | -r] [-s] [-L STRING] [--no-os] [--no-jitter]
 *        [--no-hw] [--no-env]
 *
 *   -n BYTES     number of output bytes (default 32)
 *   -x           hex output (default)
 *   -r           raw binary output (pipe it: `mrng -r -n 1048576 | ent`)
 *   -s           print source/credit status report to stderr
 *   -L STRING    mix STRING as local contributory material (zero credit)
 *   --no-os      disable the OS entropy collector
 *   --no-jitter  disable the timing-jitter collector
 *   --no-hw      disable RDSEED/RDRAND (it is zero-credit anyway)
 *   --no-env     disable the environmental trace collector
 *
 * Note: disabling collectors can make seeding impossible on purpose -
 * the generator refuses to emit rather than emit under-seeded output.
 *
 * SPDX-License-Identifier: MIT
 */

#include "mrng.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    mrng_ctx ctx;
    size_t nbytes = 32;
    int hex = 1, status = 0;
    int i;

    if (mrng_init(&ctx) != 0) {
        fprintf(stderr, "mrng: FATAL: cryptographic self-test failed\n");
        return 2;
    }

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            nbytes = (size_t)strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "-x") == 0) {
            hex = 1;
        } else if (strcmp(argv[i], "-r") == 0) {
            hex = 0;
        } else if (strcmp(argv[i], "-s") == 0) {
            status = 1;
        } else if (strcmp(argv[i], "-L") == 0 && i + 1 < argc) {
            const char *loc = argv[++i];
            mrng_mix_local(&ctx, loc, strlen(loc));
        } else if (strcmp(argv[i], "--no-os") == 0) {
            mrng_set_enabled(&ctx, MRNG_SRC_OS, 0);
        } else if (strcmp(argv[i], "--no-jitter") == 0) {
            mrng_set_enabled(&ctx, MRNG_SRC_JITTER, 0);
        } else if (strcmp(argv[i], "--no-hw") == 0) {
            mrng_set_enabled(&ctx, MRNG_SRC_HWRNG, 0);
        } else if (strcmp(argv[i], "--no-env") == 0) {
            mrng_set_enabled(&ctx, MRNG_SRC_ENV, 0);
        } else {
            fprintf(stderr,
                "usage: %s [-n BYTES] [-x|-r] [-s] [-L STR] "
                "[--no-os] [--no-jitter] [--no-hw] [--no-env]\n", argv[0]);
            mrng_destroy(&ctx);
            return 1;
        }
    }

    if (mrng_seed(&ctx, 64) != 0) {
        char rep[1024];
        mrng_report(&ctx, rep, sizeof(rep));
        fprintf(stderr,
            "mrng: refusing to emit: seeding condition not met "
            "(credited entropy must survive loss of the single "
            "most-credited source).\n%s", rep);
        mrng_destroy(&ctx);
        return 3;
    }

    if (status) {
        char rep[1024];
        mrng_report(&ctx, rep, sizeof(rep));
        fprintf(stderr, "%s", rep);
    }

    {
        uint8_t buf[4096];
        size_t remaining = nbytes;
        while (remaining > 0) {
            size_t take = remaining < sizeof(buf) ? remaining : sizeof(buf);
            if (mrng_generate(&ctx, buf, take) != 0) {
                fprintf(stderr, "mrng: generate failed\n");
                mrng_destroy(&ctx);
                return 4;
            }
            if (hex) {
                size_t j;
                for (j = 0; j < take; j++)
                    printf("%02x", buf[j]);
            } else {
                fwrite(buf, 1, take, stdout);
            }
            remaining -= take;
        }
        mrng_memwipe(buf, sizeof(buf));
        if (hex)
            printf("\n");
    }

    mrng_destroy(&ctx);
    return 0;
}
