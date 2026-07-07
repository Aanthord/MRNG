/*
 * tests/cov_shim.c - LD_PRELOAD fault-injection shim for coverage.
 *
 * Some MRNG branches only execute when the OS itself fails underneath us:
 * getrandom(2) erroring out (-> /dev/urandom fallback) and /dev/urandom
 * being unopenable (-> collect_os returns 0, and the seeding condition
 * must then be carried without the OS source). Those paths cannot be
 * triggered honestly from userspace, so this shim injects the faults:
 *
 *   MRNG_SHIM_NO_GETRANDOM=1  -> getrandom() returns -1/ENOSYS
 *   MRNG_SHIM_NO_URANDOM=1    -> fopen("/dev/urandom") returns NULL
 *
 * Build: cc -shared -fPIC -o cov_shim.so tests/cov_shim.c -ldl
 * Use:   LD_PRELOAD=./cov_shim.so MRNG_SHIM_NO_GETRANDOM=1 ./mrng -n 8
 *
 * Test-only artifact. Never ships in a package.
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

ssize_t getrandom(void *buf, size_t buflen, unsigned int flags)
{
    static ssize_t (*real)(void *, size_t, unsigned int);
    const char *deny = getenv("MRNG_SHIM_NO_GETRANDOM");
    if (deny && deny[0] == '1') {
        errno = ENOSYS;
        return -1;
    }
    if (!real)
        real = (ssize_t (*)(void *, size_t, unsigned int))
                   dlsym(RTLD_NEXT, "getrandom");
    return real ? real(buf, buflen, flags) : (errno = ENOSYS, -1);
}

FILE *fopen(const char *path, const char *mode)
{
    static FILE *(*real)(const char *, const char *);
    const char *deny = getenv("MRNG_SHIM_NO_URANDOM");
    if (deny && deny[0] == '1' && strcmp(path, "/dev/urandom") == 0) {
        errno = EACCES;
        return NULL;
    }
    if (!real)
        real = (FILE * (*)(const char *, const char *))
                   dlsym(RTLD_NEXT, "fopen");
    return real(path, mode);
}

/* glibc may route fopen through fopen64 on some paths. */
FILE *fopen64(const char *path, const char *mode)
{
    static FILE *(*real)(const char *, const char *);
    const char *deny = getenv("MRNG_SHIM_NO_URANDOM");
    if (deny && deny[0] == '1' && strcmp(path, "/dev/urandom") == 0) {
        errno = EACCES;
        return NULL;
    }
    if (!real)
        real = (FILE * (*)(const char *, const char *))
                   dlsym(RTLD_NEXT, "fopen64");
    return real(path, mode);
}

/* Fail CLOCK_MONOTONIC_RAW so the jitter harvester exercises its
 * CLOCK_MONOTONIC fallback: MRNG_SHIM_NO_RAWCLOCK=1 */
#include <time.h>
int clock_gettime(clockid_t clk, struct timespec *ts)
{
    static int (*real)(clockid_t, struct timespec *);
    const char *deny = getenv("MRNG_SHIM_NO_RAWCLOCK");
    if (!real)
        real = (int (*)(clockid_t, struct timespec *))
                   dlsym(RTLD_NEXT, "clock_gettime");
#ifdef CLOCK_MONOTONIC_RAW
    if (deny && deny[0] == '1' && clk == CLOCK_MONOTONIC_RAW) {
        errno = EINVAL;
        return -1;
    }
#endif
    return real(clk, ts);
}
