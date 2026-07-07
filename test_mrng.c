/*
 * test_mrng.c - MRNG test suite.
 *
 * The tests that matter most here are T3-T5: they are the FALSIFIERS.
 * They don't try to show the generator is good; they show the generator
 * refuses to run when its own distrust conditions aren't met, and that a
 * hostile source cannot poison an otherwise honest pool.
 *
 * SPDX-License-Identifier: MIT
 */

#include "mrng.h"
#include "sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, name) do {                                   \
    if (cond) { printf("PASS  %s\n", name); }                    \
    else      { printf("FAIL  %s\n", name); failures++; }        \
} while (0)

/* T1: cryptographic core known-answer tests. */
static void t1_selftest(void)
{
    CHECK(sha256_selftest() == 0, "T1 SHA-256 / HMAC known-answer vectors");
}

/* T2: generator refuses to emit before seeding. */
static void t2_no_output_unseeded(void)
{
    mrng_ctx ctx;
    uint8_t buf[32];
    mrng_init(&ctx);
    CHECK(mrng_generate(&ctx, buf, sizeof(buf)) != 0,
          "T2 refuses output before seeding condition is met");
    mrng_destroy(&ctx);
}

/* T3: THE FALSIFIER. With only ONE credited source, the seeding condition
 * must be unreachable no matter how much that source contributes - because
 * "any one source may be hostile" zeroes it. */
static void t3_single_source_cannot_seed(void)
{
    mrng_ctx ctx;
    int rc;
    mrng_init(&ctx);
    /* Leave OS credited; zero jitter's credit so OS is the only credited
     * source in the pool. */
    mrng_set_credit(&ctx, MRNG_SRC_JITTER, 0);
    rc = mrng_seed(&ctx, 200); /* plenty of rounds; must still fail */
    CHECK(rc != 0 && !mrng_credit_survives_worst_source(&ctx),
          "T3 FALSIFIER: one credited source can NEVER satisfy seeding");
    mrng_destroy(&ctx);
}

/* T4: with two independent credited sources, seeding succeeds, and the
 * worst-case figure (max source zeroed) is what crossed the threshold. */
static void t4_two_sources_seed(void)
{
    mrng_ctx ctx;
    int rc;
    mrng_init(&ctx);
    rc = mrng_seed(&ctx, 200);
    CHECK(rc == 0, "T4 seeding succeeds with >=2 credited sources");
    CHECK(mrng_credited_bits_worst_case(&ctx) >= MRNG_SECURITY_BITS,
          "T4 worst-case credit (max source hostile) >= threshold");
    mrng_destroy(&ctx);
}

/* T5: hardware RNG carries zero credit - enabling or disabling it must not
 * change whether the seeding condition holds. */
static void t5_hw_credit_is_zero(void)
{
    mrng_ctx a, b;
    int ra, rb;

    mrng_init(&a);
    mrng_set_enabled(&a, MRNG_SRC_HWRNG, 0);
    ra = mrng_seed(&a, 200);

    mrng_init(&b);
    /* leave hwrng enabled if present */
    rb = mrng_seed(&b, 200);

    CHECK(ra == rb,
          "T5 hardware RNG (zero credit) cannot change seedability");
    CHECK(a.sources[MRNG_SRC_HWRNG].credited_bits_x256 == 0 &&
          b.sources[MRNG_SRC_HWRNG].credited_bits_x256 == 0,
          "T5 hardware RNG credited bits are exactly zero");
    mrng_destroy(&a);
    mrng_destroy(&b);
}

/* T6: health tests. A stuck-at source must trip RCT; a heavily biased
 * source must trip APT; a plausible source must trip neither. */
static void t6_health_tests(void)
{
    mrng_health h;
    uint8_t stuck[64];
    uint8_t biased[2048];
    uint8_t plausible[4096];
    size_t i;

    /* RCT: 64 identical bytes >= cutoff of 31. */
    memset(&h, 0, sizeof(h));
    h.rct_cutoff = 31; h.apt_window = 512; h.apt_cutoff = 330;
    memset(stuck, 0xAA, sizeof(stuck));
    CHECK(mrng_health_check(&h, stuck, sizeof(stuck)) != 0,
          "T6 RCT trips on stuck-at source");

    /* APT: alternate the reference byte at ~75% frequency inside a
     * 512-sample window -> 384 occurrences > 330 cutoff. */
    memset(&h, 0, sizeof(h));
    h.rct_cutoff = 31; h.apt_window = 512; h.apt_cutoff = 330;
    for (i = 0; i < sizeof(biased); i++)
        biased[i] = (i % 4 == 3) ? (uint8_t)(i * 7 + 1) | 1 : 0x55;
    /* avoid long runs so RCT stays quiet: pattern 55 55 55 xx */
    CHECK(mrng_health_check(&h, biased, sizeof(biased)) != 0,
          "T6 APT trips on heavily biased source");

    /* Plausible: pseudo-random fill (LCG) - neither test should trip. */
    memset(&h, 0, sizeof(h));
    h.rct_cutoff = 31; h.apt_window = 512; h.apt_cutoff = 330;
    {
        uint32_t x = 0x12345678u;
        for (i = 0; i < sizeof(plausible); i++) {
            x = x * 1664525u + 1013904223u;
            plausible[i] = (uint8_t)(x >> 24);
        }
    }
    CHECK(mrng_health_check(&h, plausible, sizeof(plausible)) == 0,
          "T6 health tests stay quiet on plausible source");
}

/* T7: a tripped source loses ALL credit, past and future. */
static void t7_trip_revokes_credit(void)
{
    mrng_ctx ctx;
    uint8_t stuck[64];
    mrng_init(&ctx);
    /* Give LOCAL a credit rate, feed it good-looking bytes, then stuck
     * bytes; its credit must go to zero and stay there. */
    mrng_set_credit(&ctx, MRNG_SRC_LOCAL, 128);
    {
        uint8_t ok[256];
        size_t i;
        uint32_t x = 0xdeadbeefu;
        for (i = 0; i < sizeof(ok); i++) {
            x = x * 1664525u + 1013904223u;
            ok[i] = (uint8_t)(x >> 24);
        }
        mrng_mix_local(&ctx, ok, sizeof(ok));
    }
    CHECK(ctx.sources[MRNG_SRC_LOCAL].credited_bits_x256 > 0,
          "T7 healthy contributions earn credit");
    memset(stuck, 0x00, sizeof(stuck));
    mrng_mix_local(&ctx, stuck, sizeof(stuck));
    CHECK(ctx.sources[MRNG_SRC_LOCAL].credited_bits_x256 == 0 &&
          ctx.sources[MRNG_SRC_LOCAL].health.tripped,
          "T7 trip revokes all credit, retroactively");
    mrng_destroy(&ctx);
}

/* T8: outputs differ call-to-call and run-to-run basics; forward ratchet
 * changes the key after every generate. */
static void t8_output_sanity(void)
{
    mrng_ctx ctx;
    uint8_t a[64], b[64], key_before[MRNG_STATE_SIZE], key_after[MRNG_STATE_SIZE];
    mrng_init(&ctx);
    if (mrng_seed(&ctx, 200) != 0) {
        CHECK(0, "T8 (seed failed; cannot run output sanity)");
        return;
    }
    memcpy(key_before, ctx.key, sizeof(key_before));
    mrng_generate(&ctx, a, sizeof(a));
    memcpy(key_after, ctx.key, sizeof(key_after));
    mrng_generate(&ctx, b, sizeof(b));

    CHECK(memcmp(a, b, sizeof(a)) != 0,
          "T8 consecutive outputs differ");
    CHECK(memcmp(key_before, key_after, sizeof(key_before)) != 0,
          "T8 forward ratchet replaces the key after each output");
    {
        /* crude degeneracy check: output is not all-zero / all-equal */
        int all_same = 1;
        size_t i;
        for (i = 1; i < sizeof(a); i++)
            if (a[i] != a[0]) { all_same = 0; break; }
        CHECK(!all_same, "T8 output is not degenerate");
    }
    mrng_destroy(&ctx);
}

/* T9: local contributory mix changes the pool (hostile input cannot be a
 * no-op, honest input genuinely contributes). */
static void t9_local_mix_contributes(void)
{
    mrng_ctx a, b;
    uint8_t pa[MRNG_STATE_SIZE], pb[MRNG_STATE_SIZE];
    mrng_init(&a);
    mrng_init(&b);
    mrng_mix_local(&a, "S_local", 7);
    memcpy(pa, a.pool, sizeof(pa));
    memcpy(pb, b.pool, sizeof(pb));
    CHECK(memcmp(pa, pb, sizeof(pa)) != 0,
          "T9 local contributory material changes the pool state");
    mrng_destroy(&a);
    mrng_destroy(&b);
}

int main(void)
{
    printf("MRNG test suite\n===============\n");
    t1_selftest();
    t2_no_output_unseeded();
    t3_single_source_cannot_seed();
    t4_two_sources_seed();
    t5_hw_credit_is_zero();
    t6_health_tests();
    t7_trip_revokes_credit();
    t8_output_sanity();
    t9_local_mix_contributes();
    printf("===============\n%s (%d failure%s)\n",
           failures ? "FAILED" : "ALL TESTS PASSED",
           failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
