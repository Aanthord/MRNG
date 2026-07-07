/*
 * mrng.c - MRNG core implementation.
 *
 * Structure:
 *   1. Secure memory wipe
 *   2. SP 800-90B continuous health tests (per source)
 *   3. Entropy collectors: OS, timing jitter, hardware RNG, environment
 *   4. Pool mixing + credit accounting
 *   5. Seeding condition with the worst-source-hostile falsifier
 *   6. HMAC extract/expand output with forward ratchet
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE

#include "mrng.h"
#include "sha256.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/random.h>
#endif

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#include <immintrin.h>
#define MRNG_ARCH_X86 1
#endif

/* ------------------------------------------------------------------ */
/* 1. Secure wipe                                                     */
/* ------------------------------------------------------------------ */

void mrng_memwipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--)
        *v++ = 0;
}

/* ------------------------------------------------------------------ */
/* 2. Continuous health tests (SP 800-90B section 4.4)                */
/*                                                                    */
/* Both tests assume, conservatively, H = 1 bit of min-entropy per    */
/* 8-bit sample and a false-positive rate of alpha = 2^-30.           */
/*   RCT cutoff:  C = 1 + ceil(30 / H) = 31 identical samples         */
/*   APT: window W = 512, cutoff ~= 330 occurrences of the reference  */
/*        sample (inverse binomial at 1 - 2^-30 with p = 2^-1)        */
/* A trip is sticky: the source keeps mixing but loses all credit.    */
/* ------------------------------------------------------------------ */

#define MRNG_RCT_CUTOFF 31u
#define MRNG_APT_WINDOW 512u
#define MRNG_APT_CUTOFF 330u

static void health_init(mrng_health *h)
{
    memset(h, 0, sizeof(*h));
    h->rct_cutoff = MRNG_RCT_CUTOFF;
    h->apt_window = MRNG_APT_WINDOW;
    h->apt_cutoff = MRNG_APT_CUTOFF;
}

/* Feed raw samples; returns nonzero if the source is (now) tripped. */
int mrng_health_check(mrng_health *h, const uint8_t *buf, size_t len)
{
    size_t i;

    if (h->tripped)
        return 1;

    for (i = 0; i < len; i++) {
        uint8_t s = buf[i];

        /* Repetition Count Test */
        if (!h->initialized) {
            h->rct_last = s;
            h->rct_run = 1;
            h->apt_ref = s;
            h->apt_count = 1;
            h->apt_window_pos = 1;
            h->initialized = 1;
            continue;
        }
        if (s == h->rct_last) {
            h->rct_run++;
            if (h->rct_run >= h->rct_cutoff) {
                h->tripped = 1;
                return 1;
            }
        } else {
            h->rct_last = s;
            h->rct_run = 1;
        }

        /* Adaptive Proportion Test */
        if (h->apt_window_pos == 0) {
            h->apt_ref = s;
            h->apt_count = 1;
            h->apt_window_pos = 1;
        } else {
            if (s == h->apt_ref) {
                h->apt_count++;
                if (h->apt_count >= h->apt_cutoff) {
                    h->tripped = 1;
                    return 1;
                }
            }
            h->apt_window_pos++;
            if (h->apt_window_pos >= h->apt_window)
                h->apt_window_pos = 0;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* 3. Collectors                                                      */
/*                                                                    */
/* Each collector fills buf and returns the number of bytes written   */
/* (0 if unavailable this round).                                     */
/* ------------------------------------------------------------------ */

/* --- 3a. OS entropy ------------------------------------------------ */

static size_t collect_os(uint8_t *buf, size_t len)
{
#if defined(__linux__)
    ssize_t r = getrandom(buf, len, 0);
    if (r == (ssize_t)len)
        return len;
#endif
    {
        FILE *f = fopen("/dev/urandom", "rb");
        if (f) {
            size_t r = fread(buf, 1, len, f);
            fclose(f);
            if (r == len)
                return len;
        }
    }
    return 0;
}

/* --- 3b. CPU timing jitter ----------------------------------------- */
/*
 * Times the CPU doing deliberately memory-and-branch-unpredictable work
 * and harvests the low-order variance of CLOCK_MONOTONIC deltas. The
 * variance comes from physical effects (thermal noise, memory contention,
 * micro-architectural state) that no single vendor controls end-to-end.
 * Slow by design; this is a seeding source, not a stream source.
 *
 * Internal conditioning: 64 raw timing deltas are hashed into each
 * 32-byte output block. Credit for this source is set very low
 * (0.125 b/b by default) precisely because crediting conditioned output
 * at face value would be circular.
 */

static uint64_t jitter_now_ns(void)
{
    struct timespec ts;
#if defined(CLOCK_MONOTONIC_RAW)
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0)
#endif
        clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static size_t collect_jitter(uint8_t *buf, size_t len)
{
    /* Scratch memory the work loop walks unpredictably. */
    static uint8_t scratch[4096];
    sha256_ctx ctx;
    size_t produced = 0;
    uint32_t walker = 0x9e3779b9u;

    while (produced < len) {
        uint64_t deltas[64];
        int i;

        for (i = 0; i < 64; i++) {
            uint64_t t0 = jitter_now_ns();
            int j;
            /* Data-dependent memory walk + integer churn. The point is
             * not the values but the timing variance of computing them. */
            for (j = 0; j < 97; j++) {
                walker = walker * 1664525u + 1013904223u;
                walker ^= scratch[walker & 4095];
                scratch[(walker >> 7) & 4095] =
                    (uint8_t)(walker ^ (walker >> 13));
            }
            deltas[i] = jitter_now_ns() - t0;
        }

        {
            uint8_t block[SHA256_DIGEST_SIZE];
            size_t take = len - produced;
            sha256_init(&ctx);
            sha256_update(&ctx, deltas, sizeof(deltas));
            sha256_update(&ctx, &produced, sizeof(produced));
            sha256_final(&ctx, block);
            if (take > sizeof(block))
                take = sizeof(block);
            memcpy(buf + produced, block, take);
            produced += take;
            mrng_memwipe(block, sizeof(block));
        }
        mrng_memwipe(deltas, sizeof(deltas));
    }
    return produced;
}

/* --- 3c. Hardware RNG (x86 RDSEED / RDRAND) ------------------------ */
/* Mixed in, credited at ZERO. A hostile on-die RNG cannot subtract    */
/* entropy from the pool through a contributory extractor.             */

#ifdef MRNG_ARCH_X86
static int hw_has_rdseed(void)
{
    unsigned a, b, c, d;
    if (!__get_cpuid_count(7, 0, &a, &b, &c, &d))
        return 0;
    return (b >> 18) & 1;
}

static int hw_has_rdrand(void)
{
    unsigned a, b, c, d;
    if (!__get_cpuid(1, &a, &b, &c, &d))
        return 0;
    return (c >> 30) & 1;
}
#endif

static int hw_present(void)
{
#ifdef MRNG_ARCH_X86
    return hw_has_rdseed() || hw_has_rdrand();
#else
    return 0;
#endif
}

static size_t collect_hw(uint8_t *buf, size_t len)
{
#ifdef MRNG_ARCH_X86
    size_t produced = 0;
    int use_rdseed = hw_has_rdseed();
    int use_rdrand = hw_has_rdrand();

    if (!use_rdseed && !use_rdrand)
        return 0;

    while (produced < len) {
        unsigned long long v = 0;
        int ok = 0, tries;

        for (tries = 0; tries < 32 && !ok; tries++) {
#if defined(__RDSEED__) || defined(__x86_64__)
            if (use_rdseed)
                ok = _rdseed64_step(&v);
#endif
            if (!ok && use_rdrand)
                ok = _rdrand64_step(&v);
        }
        if (!ok)
            break; /* underflow; take what we have */

        {
            size_t take = len - produced;
            if (take > sizeof(v))
                take = sizeof(v);
            memcpy(buf + produced, &v, take);
            produced += take;
        }
    }
    return produced;
#else
    (void)buf; (void)len;
    return 0;
#endif
}

/* --- 3d. Environmental trace ---------------------------------------- */
/* Zero credit. Purpose: instance binding and replay divergence - two   */
/* otherwise identical boots diverge here even if every credited source */
/* were somehow replayed.                                               */

static size_t collect_env(uint8_t *buf, size_t len)
{
    struct {
        uint64_t mono;
        uint64_t real;
        uint64_t cpu;
        long     pid;
        long     ppid;
        void    *stack_addr;
        void    *fn_addr;
        clock_t  clk;
    } env;
    struct timespec ts;
    uint8_t d[SHA256_DIGEST_SIZE];
    size_t take = len < sizeof(d) ? len : sizeof(d);

    memset(&env, 0, sizeof(env));
    env.mono = jitter_now_ns();
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0)
        env.real = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
#if defined(CLOCK_PROCESS_CPUTIME_ID)
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0)
        env.cpu = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
#endif
    env.pid = (long)getpid();
    env.ppid = (long)getppid();
    env.stack_addr = (void *)&env;         /* ASLR trace */
    env.fn_addr = (void *)&collect_env;    /* ASLR trace */
    env.clk = clock();

    sha256(&env, sizeof(env), d);
    memcpy(buf, d, take);
    mrng_memwipe(d, sizeof(d));
    mrng_memwipe(&env, sizeof(env));
    return take;
}

/* ------------------------------------------------------------------ */
/* 4. Pool mixing + credit                                            */
/* ------------------------------------------------------------------ */

/* Domain-separation labels. */
static const char LBL_MIX[]     = "mrng.mix.v1";
static const char LBL_EXTRACT[] = "mrng.extract.v1";
static const char LBL_OUTPUT[]  = "mrng.output.v1";
static const char LBL_RATCHET[] = "mrng.ratchet.v1";

/* pool' = HMAC(key = pool, msg = label || src || counter || data)
 * Contributory: for the mix to lose entropy the adversary's data would
 * have to steer HMAC-SHA256 outputs, i.e. break the PRF. */
static void pool_mix(mrng_ctx *ctx, uint8_t src, const void *data, size_t len)
{
    sha256_ctx h;
    uint8_t k[SHA256_BLOCK_SIZE];
    uint8_t ipad[SHA256_BLOCK_SIZE], opad[SHA256_BLOCK_SIZE];
    uint8_t inner[SHA256_DIGEST_SIZE];
    int i;

    /* Inline HMAC so the (label,src,counter,data) message never needs a
     * contiguous buffer. */
    memset(k, 0, sizeof(k));
    memcpy(k, ctx->pool, MRNG_STATE_SIZE);
    for (i = 0; i < SHA256_BLOCK_SIZE; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    sha256_init(&h);
    sha256_update(&h, ipad, sizeof(ipad));
    sha256_update(&h, LBL_MIX, sizeof(LBL_MIX));
    sha256_update(&h, &src, 1);
    sha256_update(&h, &ctx->mix_counter, sizeof(ctx->mix_counter));
    sha256_update(&h, data, len);
    sha256_final(&h, inner);

    sha256_init(&h);
    sha256_update(&h, opad, sizeof(opad));
    sha256_update(&h, inner, sizeof(inner));
    sha256_final(&h, ctx->pool);

    ctx->mix_counter++;

    mrng_memwipe(k, sizeof(k));
    mrng_memwipe(ipad, sizeof(ipad));
    mrng_memwipe(opad, sizeof(opad));
    mrng_memwipe(inner, sizeof(inner));
}

/* ------------------------------------------------------------------ */
/* 5. Init / gather / seed                                            */
/* ------------------------------------------------------------------ */

static void source_setup(mrng_source *s, const char *name,
                         uint32_t credit_x256, int present)
{
    memset(s, 0, sizeof(*s));
    s->name = name;
    s->credit_per_byte_x256 = credit_x256;
    s->present = present;
    s->enabled = present;
    health_init(&s->health);
}

int mrng_init(mrng_ctx *ctx)
{
    memset(ctx, 0, sizeof(*ctx));

    if (sha256_selftest() != 0) {
        ctx->selftest_ok = 0;
        return -1;
    }
    ctx->selftest_ok = 1;

    /* Initial chaining value: label only. All entropy arrives via mixing. */
    sha256("mrng.init.v1", 12, ctx->pool);

    ctx->n_sources = MRNG_SRC__COUNT;
    /*                                     name       credit   present */
    source_setup(&ctx->sources[MRNG_SRC_OS],     "os",     128, 1);
    source_setup(&ctx->sources[MRNG_SRC_JITTER], "jitter",  32, 1);
    source_setup(&ctx->sources[MRNG_SRC_HWRNG],  "hwrng",    0, hw_present());
    source_setup(&ctx->sources[MRNG_SRC_ENV],    "env",      0, 1);
    source_setup(&ctx->sources[MRNG_SRC_LOCAL],  "local",    0, 1);

    return 0;
}

void mrng_set_credit(mrng_ctx *ctx, mrng_source_id id, uint32_t credit_x256)
{
    if ((int)id < ctx->n_sources)
        ctx->sources[id].credit_per_byte_x256 = credit_x256;
}

void mrng_set_enabled(mrng_ctx *ctx, mrng_source_id id, int enabled)
{
    if ((int)id < ctx->n_sources && id != MRNG_SRC_LOCAL)
        ctx->sources[id].enabled = enabled && ctx->sources[id].present;
}

/* Mix collected bytes from source `id`, run health tests, award credit. */
static void ingest(mrng_ctx *ctx, mrng_source_id id,
                   const uint8_t *buf, size_t len)
{
    mrng_source *s = &ctx->sources[id];

    if (len == 0)
        return;

    /* Health tests run on the bytes as collected. A trip revokes ALL
     * credit this source has ever been awarded - if it is failing now,
     * its past contributions are suspect too. Bytes still get mixed;
     * through a contributory extractor they cannot hurt. */
    mrng_health_check(&s->health, buf, len);

    pool_mix(ctx, (uint8_t)id, buf, len);
    s->bytes_contributed += len;

    if (s->health.tripped) {
        s->credited_bits_x256 = 0;
    } else {
        s->credited_bits_x256 += (uint64_t)len * s->credit_per_byte_x256;
    }
}

void mrng_mix_local(mrng_ctx *ctx, const void *data, size_t len)
{
    ingest(ctx, MRNG_SRC_LOCAL, (const uint8_t *)data, len);
}

int mrng_gather(mrng_ctx *ctx)
{
    uint8_t buf[64];
    int contributed = 0;

    if (ctx->sources[MRNG_SRC_OS].enabled) {
        size_t n = collect_os(buf, sizeof(buf));
        if (n) { ingest(ctx, MRNG_SRC_OS, buf, n); contributed++; }
    }
    if (ctx->sources[MRNG_SRC_JITTER].enabled) {
        size_t n = collect_jitter(buf, sizeof(buf));
        if (n) { ingest(ctx, MRNG_SRC_JITTER, buf, n); contributed++; }
    }
    if (ctx->sources[MRNG_SRC_HWRNG].enabled) {
        size_t n = collect_hw(buf, sizeof(buf));
        if (n) { ingest(ctx, MRNG_SRC_HWRNG, buf, n); contributed++; }
    }
    if (ctx->sources[MRNG_SRC_ENV].enabled) {
        size_t n = collect_env(buf, sizeof(buf));
        if (n) { ingest(ctx, MRNG_SRC_ENV, buf, n); contributed++; }
    }

    mrng_memwipe(buf, sizeof(buf));
    return contributed;
}

uint64_t mrng_credited_bits(const mrng_ctx *ctx)
{
    uint64_t total = 0;
    int i;
    for (i = 0; i < ctx->n_sources; i++)
        total += ctx->sources[i].credited_bits_x256;
    return total / 256;
}

uint64_t mrng_credited_bits_worst_case(const mrng_ctx *ctx)
{
    uint64_t total = 0, max = 0;
    int i;
    for (i = 0; i < ctx->n_sources; i++) {
        total += ctx->sources[i].credited_bits_x256;
        if (ctx->sources[i].credited_bits_x256 > max)
            max = ctx->sources[i].credited_bits_x256;
    }
    return (total - max) / 256;
}

int mrng_credit_survives_worst_source(const mrng_ctx *ctx)
{
    return mrng_credited_bits_worst_case(ctx) >= MRNG_SECURITY_BITS;
}

int mrng_seed(mrng_ctx *ctx, int max_rounds)
{
    int round;

    if (!ctx->selftest_ok)
        return -1;

    for (round = 0; round < max_rounds; round++) {
        if (mrng_credit_survives_worst_source(ctx)) {
            /* Fold the pool into the output key and clear the pool for the
             * next accumulation epoch. */
            hmac_sha256(ctx->pool, MRNG_STATE_SIZE,
                        LBL_EXTRACT, sizeof(LBL_EXTRACT), ctx->key);
            ctx->seeded = 1;
            return 0;
        }
        if (mrng_gather(ctx) == 0)
            return -2; /* no live collectors */
    }
    return mrng_credit_survives_worst_source(ctx) ? 0 : -3;
}

/* ------------------------------------------------------------------ */
/* 6. Output: expand + forward ratchet                                */
/* ------------------------------------------------------------------ */

int mrng_generate(mrng_ctx *ctx, void *out, size_t len)
{
    uint8_t *o = (uint8_t *)out;
    uint8_t block[SHA256_DIGEST_SIZE];
    uint64_t blk = 0;
    size_t produced = 0;

    if (!ctx->seeded || !ctx->selftest_ok)
        return -1;

    while (produced < len) {
        sha256_ctx h;
        uint8_t k[SHA256_BLOCK_SIZE], ipad[SHA256_BLOCK_SIZE],
                opad[SHA256_BLOCK_SIZE], inner[SHA256_DIGEST_SIZE];
        size_t take;
        int i;

        memset(k, 0, sizeof(k));
        memcpy(k, ctx->key, MRNG_STATE_SIZE);
        for (i = 0; i < SHA256_BLOCK_SIZE; i++) {
            ipad[i] = k[i] ^ 0x36;
            opad[i] = k[i] ^ 0x5c;
        }

        sha256_init(&h);
        sha256_update(&h, ipad, sizeof(ipad));
        sha256_update(&h, LBL_OUTPUT, sizeof(LBL_OUTPUT));
        sha256_update(&h, &ctx->out_counter, sizeof(ctx->out_counter));
        sha256_update(&h, &blk, sizeof(blk));
        sha256_final(&h, inner);

        sha256_init(&h);
        sha256_update(&h, opad, sizeof(opad));
        sha256_update(&h, inner, sizeof(inner));
        sha256_final(&h, block);

        take = len - produced;
        if (take > sizeof(block))
            take = sizeof(block);
        memcpy(o + produced, block, take);
        produced += take;
        blk++;

        mrng_memwipe(k, sizeof(k));
        mrng_memwipe(ipad, sizeof(ipad));
        mrng_memwipe(opad, sizeof(opad));
        mrng_memwipe(inner, sizeof(inner));
    }

    /* Forward ratchet: key' = HMAC(key, label || out_counter). The old key
     * is unrecoverable afterwards, so a later state compromise does not
     * expose this output (backtracking resistance). */
    {
        uint8_t newkey[SHA256_DIGEST_SIZE];
        uint8_t msg[sizeof(LBL_RATCHET) + sizeof(uint64_t)];
        memcpy(msg, LBL_RATCHET, sizeof(LBL_RATCHET));
        memcpy(msg + sizeof(LBL_RATCHET), &ctx->out_counter, sizeof(uint64_t));
        hmac_sha256(ctx->key, MRNG_STATE_SIZE, msg, sizeof(msg), newkey);
        memcpy(ctx->key, newkey, MRNG_STATE_SIZE);
        mrng_memwipe(newkey, sizeof(newkey));
    }

    ctx->out_counter++;
    mrng_memwipe(block, sizeof(block));
    return 0;
}

/* ------------------------------------------------------------------ */
/* Reporting / teardown                                               */
/* ------------------------------------------------------------------ */

void mrng_report(const mrng_ctx *ctx, char *buf, size_t buflen)
{
    int i, off = 0;

    off += snprintf(buf + off, buflen > (size_t)off ? buflen - off : 0,
        "MRNG status: selftest=%s seeded=%s\n"
        "credited=%llu bits, worst-case(-max source)=%llu bits, "
        "threshold=%d, survives-worst-source=%s\n",
        ctx->selftest_ok ? "ok" : "FAIL",
        ctx->seeded ? "yes" : "no",
        (unsigned long long)mrng_credited_bits(ctx),
        (unsigned long long)mrng_credited_bits_worst_case(ctx),
        MRNG_SECURITY_BITS,
        mrng_credit_survives_worst_source(ctx) ? "YES" : "NO");

    for (i = 0; i < ctx->n_sources; i++) {
        const mrng_source *s = &ctx->sources[i];
        off += snprintf(buf + off, buflen > (size_t)off ? buflen - off : 0,
            "  [%d] %-7s present=%d enabled=%d credit=%u/256 per byte, "
            "bytes=%llu, credited=%llu bits, health=%s\n",
            i, s->name, s->present, s->enabled, s->credit_per_byte_x256,
            (unsigned long long)s->bytes_contributed,
            (unsigned long long)(s->credited_bits_x256 / 256),
            s->health.tripped ? "TRIPPED" : "ok");
    }
    if (buflen)
        buf[buflen - 1] = '\0';
}

void mrng_destroy(mrng_ctx *ctx)
{
    mrng_memwipe(ctx, sizeof(*ctx));
}
