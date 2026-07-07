/*
 * mrng.c - MRNG core implementation.
 *
 * Structure:
 *   1. Secure memory wipe
 *   2. SP 800-90B continuous health tests (per source)
 *   3. Entropy collectors: OS, timing jitter, hardware RNG, environment
 *   4. Dual-chain pool mixing + credit accounting
 *   5. Seeding condition with the worst-source-hostile falsifier
 *   6. Output: XOR combiner over both chains + forward ratchet
 *
 * Primitive doctrine: every operation runs through TWO independent
 * chains - HMAC-SHA-256 (chain A) and keyed BLAKE2s (chain B) - and
 * output is the XOR of the two PRF streams. Neither primitive family is
 * trusted alone. No SHA-3, no AES. See mrng.h for the full rationale.
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE

#include "mrng.h"
#include "sha256.h"
#include "blake2s.h"
#include "est90b.h"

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
 * NO internal conditioning, on purpose. Each output byte is the raw
 * low-order byte of one timing delta. Hashing the deltas before the
 * health tests would mean the tests certify the hash's whitening, not
 * the noise source - a stuck clock would pass forever behind SHA-256.
 * Raw samples keep the SP 800-90B tests honest: a degraded or quantized
 * timer trips RCT/APT and the source loses all credit. The pool's
 * extractor does the conditioning, where it belongs. Credit is 1/16 bit
 * per sample byte, far below any plausible jitter floor.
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
    static int warmed;
    size_t produced = 0;
    uint32_t walker = 0x9e3779b9u;

    /* Burn-in: the first pass walks a zero-filled scratch buffer with
     * cold caches, so its timing distribution is systematically
     * different. Those samples are discarded, not credited. */
    if (!warmed) {
        uint8_t sink[256];
        size_t i;
        for (i = 0; i < sizeof(sink); i++) {
            uint64_t t0 = jitter_now_ns();
            int j;
            for (j = 0; j < 97; j++) {
                walker = walker * 1664525u + 1013904223u;
                walker ^= scratch[walker & 4095];
                scratch[(walker >> 7) & 4095] =
                    (uint8_t)(walker ^ (walker >> 13));
            }
            sink[i] = (uint8_t)(jitter_now_ns() - t0);
        }
        mrng_memwipe(sink, sizeof(sink));
        warmed = 1;
    }

    while (produced < len) {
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
        /* One raw sample per delta: the low-order byte, where the
         * physical variance lives. */
        buf[produced++] = (uint8_t)(jitter_now_ns() - t0);
    }
    return produced;
}

/* --- 3b2. Timer/scheduler latency noise ----------------------------- */
/*
 * Measures the actual elapsed time of a nominal 1 microsecond
 * clock_nanosleep(2). The result is dominated by timer-interrupt
 * programming granularity, scheduler wakeup latency, timer slack, and
 * power-state exit costs - a different physical/administrative noise
 * mechanism from the JITTER work-loop (which measures execution-unit
 * and memory-hierarchy timing). Two mechanisms means the worst-source-
 * hostile falsifier has real independence to lean on.
 *
 * RAW samples, one low-order byte of elapsed nanoseconds per sleep, so
 * the health tests and the startup estimate see the noise source
 * itself. On systems where sleep latency is quantized to the sample
 * byte (coarse tick, deterministic wakeups), the estimate and health
 * tests drive its credit to ~0 and the source safely contributes
 * nothing. Slow by design; a seeding source, not a stream source.
 */

static size_t collect_sched(uint8_t *buf, size_t len)
{
    size_t produced = 0;

    while (produced < len) {
        struct timespec req = { 0, 1000 }; /* nominal 1us */
        uint64_t t0 = jitter_now_ns();
        (void)nanosleep(&req, 0);
        buf[produced++] = (uint8_t)(jitter_now_ns() - t0);
    }
    return produced;
}

/* --- Hypervisor detection (reporting only) -------------------------- */
/* Virtualized clocks are the leading cause of degraded timing entropy.
 * The measured assessment - not this flag - is what actually gates
 * credit; the flag is surfaced in the report so an operator can see WHY
 * a timing source measured low. */

static int detect_hypervisor(void)
{
#ifdef MRNG_ARCH_X86
    unsigned a, b, c, d;
    if (!__get_cpuid(1, &a, &b, &c, &d))
        return 0;
    return (c >> 31) & 1;
#else
    return 0;
#endif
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
    uint8_t d[BLAKE2S_OUT_SIZE];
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

    /* Compaction only (zero credit): BLAKE2s, so this path adds no
     * SHA-2 dependence. */
    blake2s(&env, sizeof(env), d);
    memcpy(buf, d, take);
    mrng_memwipe(d, sizeof(d));
    mrng_memwipe(&env, sizeof(env));
    return take;
}

/* ------------------------------------------------------------------ */
/* 4. Dual-chain pool mixing + credit                                 */
/* ------------------------------------------------------------------ */

/* Domain-separation labels, one set per primitive chain. */
static const char LBL_INIT_SHA[]    = "mrng.sha2.init.v2";
static const char LBL_MIX_SHA[]     = "mrng.sha2.mix.v2";
static const char LBL_EXTRACT_SHA[] = "mrng.sha2.extract.v2";
static const char LBL_OUTPUT_SHA[]  = "mrng.sha2.output.v2";
static const char LBL_RATCHET_SHA[] = "mrng.sha2.ratchet.v2";

static const char LBL_INIT_B2[]     = "mrng.b2s.init.v2";
static const char LBL_MIX_B2[]      = "mrng.b2s.mix.v2";
static const char LBL_EXTRACT_B2[]  = "mrng.b2s.extract.v2";
static const char LBL_OUTPUT_B2[]   = "mrng.b2s.output.v2";
static const char LBL_RATCHET_B2[]  = "mrng.b2s.ratchet.v2";

static const char LBL_RESEED_SHA[]  = "mrng.sha2.reseed.v2";
static const char LBL_RESEED_B2[]   = "mrng.b2s.reseed.v2";

/* Absorb (label || src || counter || data) into BOTH chains:
 *
 *   pool_sha' = HMAC-SHA256(key = pool_sha, msg)
 *   pool_b2'  = BLAKE2s   (key = pool_b2,  msg)
 *
 * Contributory: for either mix to lose entropy the adversary's data
 * would have to steer that chain's PRF outputs, i.e. break the PRF -
 * and to hurt the generator it would have to break BOTH. */
static void pool_mix(mrng_ctx *ctx, uint8_t src, const void *data, size_t len)
{
    sha256_ctx h;
    blake2s_ctx b;
    uint8_t k[SHA256_BLOCK_SIZE];
    uint8_t ipad[SHA256_BLOCK_SIZE], opad[SHA256_BLOCK_SIZE];
    uint8_t inner[SHA256_DIGEST_SIZE];
    int i;

    /* Chain A - inline HMAC so the (label,src,counter,data) message
     * never needs a contiguous buffer. */
    memset(k, 0, sizeof(k));
    memcpy(k, ctx->pool_sha, MRNG_STATE_SIZE);
    for (i = 0; i < SHA256_BLOCK_SIZE; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    sha256_init(&h);
    sha256_update(&h, ipad, sizeof(ipad));
    sha256_update(&h, LBL_MIX_SHA, sizeof(LBL_MIX_SHA));
    sha256_update(&h, &src, 1);
    sha256_update(&h, &ctx->mix_counter, sizeof(ctx->mix_counter));
    sha256_update(&h, data, len);
    sha256_final(&h, inner);

    sha256_init(&h);
    sha256_update(&h, opad, sizeof(opad));
    sha256_update(&h, inner, sizeof(inner));
    sha256_final(&h, ctx->pool_sha);

    /* Chain B - BLAKE2s is natively keyed; same message, own label. */
    blake2s_init(&b, ctx->pool_b2, MRNG_STATE_SIZE);
    blake2s_update(&b, LBL_MIX_B2, sizeof(LBL_MIX_B2));
    blake2s_update(&b, &src, 1);
    blake2s_update(&b, &ctx->mix_counter, sizeof(ctx->mix_counter));
    blake2s_update(&b, data, len);
    blake2s_final(&b, ctx->pool_b2);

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
                         uint32_t credit_x256, int present, int assess)
{
    memset(s, 0, sizeof(*s));
    s->name = name;
    s->credit_per_byte_x256 = credit_x256;
    s->credit_ceiling_x256 = credit_x256;
    s->present = present;
    s->enabled = present;
    s->assess = assess;
    health_init(&s->health);
}

int mrng_init(mrng_ctx *ctx)
{
    memset(ctx, 0, sizeof(*ctx));

    /* BOTH primitive cores must pass their KATs. The combiner tolerates
     * a cryptanalytic break of one family; it does not tolerate running
     * on top of a miscompiled or corrupted implementation of either. */
    if (sha256_selftest() != 0 || blake2s_selftest() != 0) {
        ctx->selftest_ok = 0;
        return -1;
    }
    ctx->selftest_ok = 1;

    /* Initial chaining values: labels only, one per chain. All entropy
     * arrives via mixing. */
    sha256(LBL_INIT_SHA, sizeof(LBL_INIT_SHA), ctx->pool_sha);
    blake2s(LBL_INIT_B2, sizeof(LBL_INIT_B2), ctx->pool_b2);

    ctx->reseed_interval = MRNG_RESEED_INTERVAL_DEFAULT;
    ctx->hypervisor = detect_hypervisor();

    ctx->n_sources = MRNG_SRC__COUNT;
    /* Raw timing sources carry a CEILING that the startup measurement
     * can only lower (assess=1).            name    ceiling present assess */
    source_setup(&ctx->sources[MRNG_SRC_OS],     "os",     128, 1, 0);
    source_setup(&ctx->sources[MRNG_SRC_JITTER], "jitter",  16, 1, 1);
    source_setup(&ctx->sources[MRNG_SRC_HWRNG],  "hwrng",    0, hw_present(), 0);
    source_setup(&ctx->sources[MRNG_SRC_ENV],    "env",      0, 1, 0);
    source_setup(&ctx->sources[MRNG_SRC_LOCAL],  "local",    0, 1, 0);
    source_setup(&ctx->sources[MRNG_SRC_SCHED],  "sched",   16, 1, 1);

    return 0;
}

void mrng_set_reseed_interval(mrng_ctx *ctx, uint64_t bytes)
{
    ctx->reseed_interval = bytes;
}

void mrng_set_credit(mrng_ctx *ctx, mrng_source_id id, uint32_t credit_x256)
{
    if ((int)id < ctx->n_sources) {
        /* The caller's rate is also the new ceiling: a later assessment
         * may lower the effective rate below this but never raise it
         * above the caller's word. */
        ctx->sources[id].credit_per_byte_x256 = credit_x256;
        ctx->sources[id].credit_ceiling_x256 = credit_x256;
    }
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
        s->epoch_credited_x256 = 0;
    } else {
        uint64_t add = (uint64_t)len * s->credit_per_byte_x256;
        s->credited_bits_x256 += add;
        s->epoch_credited_x256 += add;
    }
}

/* Startup assessment: measure each raw source's min-entropy over a
 * block of raw samples BEFORE trusting the static table. The samples
 * are health-tested and mixed afterward (they are real contributions),
 * but credit for them - and for everything after - accrues at the
 * measured rate. A collector this cannot be run for keeps rate 0. */
static void assess_sources(mrng_ctx *ctx)
{
    uint8_t buf[MRNG_ASSESS_SAMPLES];
    int i;

    for (i = 0; i < ctx->n_sources; i++) {
        mrng_source *s = &ctx->sources[i];
        size_t n;
        uint32_t rate;

        if (!s->assess || !s->enabled)
            continue;

        n = mrng_collect_raw(ctx, (mrng_source_id)i, buf, sizeof(buf));
        if (n < MRNG_EST_MIN_SAMPLES) {
            s->measured_H_x256 = 0;
            s->credit_per_byte_x256 = 0;
            continue;
        }

        s->measured_H_x256 = mrng_est_minentropy_x256(buf, n);
        rate = s->measured_H_x256 / MRNG_EST_SAFETY_DIV;
        if (rate > s->credit_ceiling_x256)
            rate = s->credit_ceiling_x256;
        s->credit_per_byte_x256 = rate;

        /* The assessment block itself is contributed at the measured
         * rate, through the same health tests as any other bytes. */
        ingest(ctx, (mrng_source_id)i, buf, n);
    }
    mrng_memwipe(buf, sizeof(buf));
    ctx->assessed = 1;
}

void mrng_mix_local(mrng_ctx *ctx, const void *data, size_t len)
{
    ingest(ctx, MRNG_SRC_LOCAL, (const uint8_t *)data, len);
}

size_t mrng_collect_raw(mrng_ctx *ctx, mrng_source_id id,
                        uint8_t *buf, size_t len)
{
    if ((int)id >= ctx->n_sources || !ctx->sources[id].present)
        return 0;
    switch (id) {
    case MRNG_SRC_OS:     return collect_os(buf, len);
    case MRNG_SRC_JITTER: return collect_jitter(buf, len);
    case MRNG_SRC_HWRNG:  return collect_hw(buf, len);
    case MRNG_SRC_ENV:    return collect_env(buf, len);
    case MRNG_SRC_SCHED:  return collect_sched(buf, len);
    default:              return 0; /* LOCAL has no collector */
    }
}

int mrng_gather(mrng_ctx *ctx)
{
    uint8_t buf[128];
    int contributed = 0;

    if (ctx->sources[MRNG_SRC_OS].enabled) {
        size_t n = collect_os(buf, 64);
        if (n) { ingest(ctx, MRNG_SRC_OS, buf, n); contributed++; }
    }
    if (ctx->sources[MRNG_SRC_JITTER].enabled) {
        /* 128 raw samples per round: same measurement work as the old
         * conditioned collector (it burned 128 deltas per round too),
         * and the same credited rate per delta - but the health tests
         * now see every delta instead of a hash of them. */
        size_t n = collect_jitter(buf, sizeof(buf));
        if (n) { ingest(ctx, MRNG_SRC_JITTER, buf, n); contributed++; }
    }
    if (ctx->sources[MRNG_SRC_HWRNG].enabled) {
        size_t n = collect_hw(buf, 64);
        if (n) { ingest(ctx, MRNG_SRC_HWRNG, buf, n); contributed++; }
    }
    if (ctx->sources[MRNG_SRC_ENV].enabled) {
        size_t n = collect_env(buf, 64);
        if (n) { ingest(ctx, MRNG_SRC_ENV, buf, n); contributed++; }
    }
    if (ctx->sources[MRNG_SRC_SCHED].enabled) {
        /* 32 raw sleep-latency samples per round; each costs one short
         * nanosleep, so this bounds the per-round wall-clock cost. */
        size_t n = collect_sched(buf, 32);
        if (n) { ingest(ctx, MRNG_SRC_SCHED, buf, n); contributed++; }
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

    /* Measure before trusting: raw sources are assessed once, and their
     * effective credit rates derived from the estimate, before any
     * seeding credit accumulates at those rates. */
    if (!ctx->assessed)
        assess_sources(ctx);

    for (round = 0; round < max_rounds; round++) {
        if (mrng_credit_survives_worst_source(ctx)) {
            /* Fold each pool into its chain's output key. The two keys
             * are derived through different primitives, so learning one
             * chain's key by breaking its hash reveals nothing about
             * the sibling key. */
            hmac_sha256(ctx->pool_sha, MRNG_STATE_SIZE,
                        LBL_EXTRACT_SHA, sizeof(LBL_EXTRACT_SHA),
                        ctx->key_sha);
            blake2s_keyed(ctx->pool_b2, MRNG_STATE_SIZE,
                          LBL_EXTRACT_B2, sizeof(LBL_EXTRACT_B2),
                          ctx->key_b2);
            ctx->seeded = 1;
            return 0;
        }
        if (mrng_gather(ctx) == 0)
            return -2; /* no live collectors */
    }
    return mrng_credit_survives_worst_source(ctx) ? 0 : -3;
}

/* Reseed fold: absorb the current pools (which have been accumulating
 * gathered entropy) into the output keys, KEYED BY THE OLD KEYS:
 *
 *     key_sha' = HMAC-SHA256(key_sha, LBL_RESEED_SHA || pool_sha)
 *     key_b2'  = BLAKE2s   (key_b2,  LBL_RESEED_B2  || pool_b2)
 *
 * Chaining the old key means a reseed can never weaken the keys - even
 * a gather that contributed nothing leaves this at least as strong as
 * the ordinary ratchet - while fresh pool entropy restores security
 * after a state compromise (prediction resistance). */
static void reseed_fold(mrng_ctx *ctx)
{
    uint8_t newkey[SHA256_DIGEST_SIZE];
    uint8_t msg_sha[sizeof(LBL_RESEED_SHA) + MRNG_STATE_SIZE];
    uint8_t msg_b2[sizeof(LBL_RESEED_B2) + MRNG_STATE_SIZE];

    memcpy(msg_sha, LBL_RESEED_SHA, sizeof(LBL_RESEED_SHA));
    memcpy(msg_sha + sizeof(LBL_RESEED_SHA), ctx->pool_sha, MRNG_STATE_SIZE);
    hmac_sha256(ctx->key_sha, MRNG_STATE_SIZE, msg_sha, sizeof(msg_sha),
                newkey);
    memcpy(ctx->key_sha, newkey, MRNG_STATE_SIZE);

    memcpy(msg_b2, LBL_RESEED_B2, sizeof(LBL_RESEED_B2));
    memcpy(msg_b2 + sizeof(LBL_RESEED_B2), ctx->pool_b2, MRNG_STATE_SIZE);
    blake2s_keyed(ctx->key_b2, MRNG_STATE_SIZE, msg_b2, sizeof(msg_b2),
                  newkey);
    memcpy(ctx->key_b2, newkey, MRNG_STATE_SIZE);

    mrng_memwipe(newkey, sizeof(newkey));
    mrng_memwipe(msg_sha, sizeof(msg_sha));
    mrng_memwipe(msg_b2, sizeof(msg_b2));
}

/* ------------------------------------------------------------------ */
/* 6. Output: XOR combiner over both chains + forward ratchet         */
/*                                                                    */
/* block = HMAC-SHA256(key_sha, LBL_OUTPUT_SHA || out_ctr || blk)     */
/*       ^ BLAKE2s   (key_b2,  LBL_OUTPUT_B2  || out_ctr || blk)     */
/*                                                                    */
/* The XOR of two PRF streams under independent keys is the standard  */
/* robust PRF combiner: the result is a secure PRF as long as EITHER  */
/* underlying PRF is. An adversary who fully breaks SHA-2 still faces */
/* a one-time-pad-like mask from BLAKE2s, and vice versa. Predicting  */
/* output therefore requires breaking both design families at once.   */
/* ------------------------------------------------------------------ */

int mrng_generate(mrng_ctx *ctx, void *out, size_t len)
{
    uint8_t *o = (uint8_t *)out;
    uint8_t bs[SHA256_DIGEST_SIZE], bb[BLAKE2S_OUT_SIZE];
    uint64_t blk = 0;
    size_t produced = 0;

    if (!ctx->seeded || !ctx->selftest_ok)
        return -1;

    /* Opportunistic auto-reseed: past the interval, fold a fresh gather
     * round into both chains before producing, so long output streams
     * never drift into pure deterministic expansion. */
    if (ctx->reseed_interval &&
        ctx->bytes_since_reseed >= ctx->reseed_interval) {
        (void)mrng_gather(ctx);
        reseed_fold(ctx);
        ctx->bytes_since_reseed = 0;
    }

    while (produced < len) {
        uint8_t msg_sha[sizeof(LBL_OUTPUT_SHA) + 2 * sizeof(uint64_t)];
        uint8_t msg_b2[sizeof(LBL_OUTPUT_B2) + 2 * sizeof(uint64_t)];
        size_t take;
        int i;

        memcpy(msg_sha, LBL_OUTPUT_SHA, sizeof(LBL_OUTPUT_SHA));
        memcpy(msg_sha + sizeof(LBL_OUTPUT_SHA),
               &ctx->out_counter, sizeof(uint64_t));
        memcpy(msg_sha + sizeof(LBL_OUTPUT_SHA) + sizeof(uint64_t),
               &blk, sizeof(uint64_t));
        hmac_sha256(ctx->key_sha, MRNG_STATE_SIZE,
                    msg_sha, sizeof(msg_sha), bs);

        memcpy(msg_b2, LBL_OUTPUT_B2, sizeof(LBL_OUTPUT_B2));
        memcpy(msg_b2 + sizeof(LBL_OUTPUT_B2),
               &ctx->out_counter, sizeof(uint64_t));
        memcpy(msg_b2 + sizeof(LBL_OUTPUT_B2) + sizeof(uint64_t),
               &blk, sizeof(uint64_t));
        blake2s_keyed(ctx->key_b2, MRNG_STATE_SIZE,
                      msg_b2, sizeof(msg_b2), bb);

        take = len - produced;
        if (take > SHA256_DIGEST_SIZE)
            take = SHA256_DIGEST_SIZE;
        for (i = 0; i < (int)take; i++)
            o[produced + i] = bs[i] ^ bb[i];
        produced += take;
        blk++;
    }

    /* Forward ratchet, one per chain, each through its own primitive:
     * key' = PRF(key, label || out_counter). The old keys are
     * unrecoverable afterwards, so a later state compromise does not
     * expose this output (backtracking resistance). */
    {
        uint8_t newkey[SHA256_DIGEST_SIZE];
        uint8_t msg[sizeof(LBL_RATCHET_SHA) + sizeof(uint64_t)];
        memcpy(msg, LBL_RATCHET_SHA, sizeof(LBL_RATCHET_SHA));
        memcpy(msg + sizeof(LBL_RATCHET_SHA),
               &ctx->out_counter, sizeof(uint64_t));
        hmac_sha256(ctx->key_sha, MRNG_STATE_SIZE, msg, sizeof(msg), newkey);
        memcpy(ctx->key_sha, newkey, MRNG_STATE_SIZE);
        mrng_memwipe(newkey, sizeof(newkey));
    }
    {
        uint8_t newkey[BLAKE2S_OUT_SIZE];
        uint8_t msg[sizeof(LBL_RATCHET_B2) + sizeof(uint64_t)];
        memcpy(msg, LBL_RATCHET_B2, sizeof(LBL_RATCHET_B2));
        memcpy(msg + sizeof(LBL_RATCHET_B2),
               &ctx->out_counter, sizeof(uint64_t));
        blake2s_keyed(ctx->key_b2, MRNG_STATE_SIZE, msg, sizeof(msg), newkey);
        memcpy(ctx->key_b2, newkey, MRNG_STATE_SIZE);
        mrng_memwipe(newkey, sizeof(newkey));
    }

    ctx->out_counter++;
    ctx->bytes_since_reseed += len;
    mrng_memwipe(bs, sizeof(bs));
    mrng_memwipe(bb, sizeof(bb));
    return 0;
}

int mrng_generate_strict(mrng_ctx *ctx, void *out, size_t len,
                         int max_rounds)
{
    uint64_t need_x256;
    int round, i, met = 0;

    if (!ctx->seeded || !ctx->selftest_ok)
        return -1;

    /* Fresh-entropy epoch starts now: only credit earned inside this
     * call counts, and it must survive the worst-source falsifier. */
    for (i = 0; i < ctx->n_sources; i++)
        ctx->sources[i].epoch_credited_x256 = 0;

    need_x256 = (uint64_t)len * 8u * MRNG_STRICT_OVERSAMPLE * 256u;

    for (round = 0; round < max_rounds; round++) {
        uint64_t total = 0, max = 0;
        for (i = 0; i < ctx->n_sources; i++) {
            uint64_t e = ctx->sources[i].epoch_credited_x256;
            total += e;
            if (e > max)
                max = e;
        }
        if (total - max >= need_x256) {
            met = 1;
            break;
        }
        if (mrng_gather(ctx) == 0)
            return -2; /* no live collectors */
    }
    if (!met) {
        uint64_t total = 0, max = 0;
        for (i = 0; i < ctx->n_sources; i++) {
            uint64_t e = ctx->sources[i].epoch_credited_x256;
            total += e;
            if (e > max)
                max = e;
        }
        if (total - max < need_x256)
            return -3; /* refuse: not enough fresh entropy harvested */
    }

    /* The harvested entropy reaches the keys before a single byte is
     * emitted, and the epoch's books are closed. */
    reseed_fold(ctx);
    ctx->bytes_since_reseed = 0;
    return mrng_generate(ctx, out, len);
}

/* ------------------------------------------------------------------ */
/* Reporting / teardown                                               */
/* ------------------------------------------------------------------ */

void mrng_report(const mrng_ctx *ctx, char *buf, size_t buflen)
{
    int i, off = 0;

    off += snprintf(buf + off, buflen > (size_t)off ? buflen - off : 0,
        "MRNG status: selftest=%s seeded=%s assessed=%s hypervisor=%s "
        "combiner=HMAC-SHA-256(x)BLAKE2s\n"
        "credited=%llu bits, worst-case(-max source)=%llu bits, "
        "threshold=%d, survives-worst-source=%s\n",
        ctx->selftest_ok ? "ok" : "FAIL",
        ctx->seeded ? "yes" : "no",
        ctx->assessed ? "yes" : "no",
        ctx->hypervisor ? "YES" : "no",
        (unsigned long long)mrng_credited_bits(ctx),
        (unsigned long long)mrng_credited_bits_worst_case(ctx),
        MRNG_SECURITY_BITS,
        mrng_credit_survives_worst_source(ctx) ? "YES" : "NO");

    for (i = 0; i < ctx->n_sources; i++) {
        const mrng_source *s = &ctx->sources[i];
        char meas[40];
        if (s->assess && ctx->assessed)
            snprintf(meas, sizeof(meas), " measured-H=%u.%03u b/sample",
                     s->measured_H_x256 / 256,
                     (s->measured_H_x256 % 256) * 1000 / 256);
        else
            meas[0] = '\0';
        off += snprintf(buf + off, buflen > (size_t)off ? buflen - off : 0,
            "  [%d] %-7s present=%d enabled=%d credit=%u/256 per byte, "
            "bytes=%llu, credited=%llu bits, health=%s%s\n",
            i, s->name, s->present, s->enabled, s->credit_per_byte_x256,
            (unsigned long long)s->bytes_contributed,
            (unsigned long long)(s->credited_bits_x256 / 256),
            s->health.tripped ? "TRIPPED" : "ok", meas);
    }
    if (buflen)
        buf[buflen - 1] = '\0';
}

void mrng_destroy(mrng_ctx *ctx)
{
    mrng_memwipe(ctx, sizeof(*ctx));
}
