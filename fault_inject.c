/*
 * fault_inject.c - LD_PRELOAD shim for coverage of failure paths that
 * cannot be reached on a healthy system. Test infrastructure only; never
 * ships in the package. Keeps fault-injection hooks OUT of production
 * code - the library under test is byte-identical to what ships.
 *
 * Environment switches:
 *   MRNG_FI_GETRANDOM=1   getrandom(2) fails with ENOSYS
 *                         -> exercises the /dev/urandom fallback
 *   MRNG_FI_FOPEN=1       fopen("/dev/urandom") returns NULL
 *                         -> exercises total OS-source failure
 *   MRNG_FI_RAWCLOCK=1    clock_gettime(CLOCK_MONOTONIC_RAW) fails
 *                         -> exercises the CLOCK_MONOTONIC fallback
 *
 * Build:  gcc -shared -fPIC -o fault_inject.so fault_inject.c -ldl
 * Use:    LD_PRELOAD=./fault_inject.so MRNG_FI_GETRANDOM=1 ./mrng_test_cov
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

ssize_t getrandom(void *buf, size_t buflen, unsigned int flags)
{
    static ssize_t (*real)(void *, size_t, unsigned int);
    if (getenv("MRNG_FI_GETRANDOM")) {
        errno = ENOSYS;
        return -1;
    }
    if (!real)
        real = (ssize_t (*)(void *, size_t, unsigned int))
                   dlsym(RTLD_NEXT, "getrandom");
    return real(buf, buflen, flags);
}

FILE *fopen(const char *path, const char *mode)
{
    static FILE *(*real)(const char *, const char *);
    if (getenv("MRNG_FI_FOPEN") && strcmp(path, "/dev/urandom") == 0) {
        errno = EACCES;
        return NULL;
    }
    if (!real)
        real = (FILE *(*)(const char *, const char *))
                   dlsym(RTLD_NEXT, "fopen");
    return real(path, mode);
}

int clock_gettime(clockid_t clk, struct timespec *ts)
{
    static int (*real)(clockid_t, struct timespec *);
#ifdef CLOCK_MONOTONIC_RAW
    if (clk == CLOCK_MONOTONIC_RAW && getenv("MRNG_FI_RAWCLOCK")) {
        errno = EINVAL;
        return -1;
    }
#endif
    if (!real)
        real = (int (*)(clockid_t, struct timespec *))
                   dlsym(RTLD_NEXT, "clock_gettime");
    return real(clk, ts);
}
