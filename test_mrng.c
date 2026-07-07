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
#include "blake2s.h"
#include "est90b.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, name) do {                                   \
    if (cond) { printf("PASS  %s\n", name); }                    \
    else      { printf("FAIL  %s\n", name); failures++; }        \
} while (0)

/* T1: cryptographic core known-answer tests - BOTH primitive families. */
static void t1_selftest(void)
{
    CHECK(sha256_selftest() == 0, "T1 SHA-256 / HMAC known-answer vectors");
    CHECK(blake2s_selftest() == 0, "T1 BLAKE2s known-answer vectors");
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
    /* Leave OS credited; zero the other credited sources so OS is the
     * only credited source in the pool. */
    mrng_set_credit(&ctx, MRNG_SRC_JITTER, 0);
    mrng_set_credit(&ctx, MRNG_SRC_SCHED, 0);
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

/* T8: outputs differ call-to-call and run-to-run basics; the forward
 * ratchet advances BOTH chain keys after every generate. */
static void t8_output_sanity(void)
{
    mrng_ctx ctx;
    uint8_t a[64], b[64];
    uint8_t ks_before[MRNG_STATE_SIZE], ks_after[MRNG_STATE_SIZE];
    uint8_t kb_before[MRNG_STATE_SIZE], kb_after[MRNG_STATE_SIZE];
    mrng_init(&ctx);
    if (mrng_seed(&ctx, 200) != 0) {
        CHECK(0, "T8 (seed failed; cannot run output sanity)");
        return;
    }
    memcpy(ks_before, ctx.key_sha, sizeof(ks_before));
    memcpy(kb_before, ctx.key_b2, sizeof(kb_before));
    mrng_generate(&ctx, a, sizeof(a));
    memcpy(ks_after, ctx.key_sha, sizeof(ks_after));
    memcpy(kb_after, ctx.key_b2, sizeof(kb_after));
    mrng_generate(&ctx, b, sizeof(b));

    CHECK(memcmp(a, b, sizeof(a)) != 0,
          "T8 consecutive outputs differ");
    CHECK(memcmp(ks_before, ks_after, sizeof(ks_before)) != 0 &&
          memcmp(kb_before, kb_after, sizeof(kb_before)) != 0,
          "T8 forward ratchet replaces BOTH chain keys after each output");
    CHECK(memcmp(ks_after, kb_after, MRNG_STATE_SIZE) != 0,
          "T8 the two chain keys are distinct");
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

/* T9: local contributory mix changes BOTH pools (hostile input cannot be
 * a no-op on either chain, honest input genuinely contributes to both). */
static void t9_local_mix_contributes(void)
{
    mrng_ctx a, b;
    mrng_init(&a);
    mrng_init(&b);
    mrng_mix_local(&a, "S_local", 7);
    CHECK(memcmp(a.pool_sha, b.pool_sha, MRNG_STATE_SIZE) != 0 &&
          memcmp(a.pool_b2, b.pool_b2, MRNG_STATE_SIZE) != 0,
          "T9 local contributory material changes both chains' pools");
    mrng_destroy(&a);
    mrng_destroy(&b);
}

/* T10: HMAC long-key path (key > block size gets pre-hashed) and
 * streaming-vs-oneshot equivalence across irregular chunk boundaries. */
static void t10_sha256_edges(void)
{
    /* RFC 4231 test case 6: 131-byte key of 0xaa. */
    static const uint8_t v[SHA256_DIGEST_SIZE] = {
        0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f,
        0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5, 0xb7, 0x7f,
        0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14,
        0x05, 0x46, 0x04, 0x0f, 0x0e, 0xe3, 0x7f, 0x54
    };
    uint8_t key[131], d1[SHA256_DIGEST_SIZE], d2[SHA256_DIGEST_SIZE];
    uint8_t msg[1000];
    size_t i;

    memset(key, 0xaa, sizeof(key));
    hmac_sha256(key, sizeof(key),
                "Test Using Larger Than Block-Size Key - Hash Key First", 54,
                d1);
    CHECK(memcmp(d1, v, sizeof(v)) == 0,
          "T10 HMAC with key longer than block size (RFC 4231 TC6)");

    for (i = 0; i < sizeof(msg); i++)
        msg[i] = (uint8_t)(i * 251 + 13);
    sha256(msg, sizeof(msg), d1);
    {
        sha256_ctx c;
        size_t off = 0;
        static const size_t chunks[] = { 1, 3, 63, 64, 65, 128, 500, 176 };
        sha256_init(&c);
        for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
            sha256_update(&c, msg + off, chunks[i]);
            off += chunks[i];
        }
        sha256_final(&c, d2);
    }
    CHECK(memcmp(d1, d2, sizeof(d1)) == 0,
          "T10 streaming hash equals one-shot across odd chunk sizes");
}

/* T11: a tripped health state short-circuits immediately on re-entry. */
static void t11_health_reentry(void)
{
    mrng_health h;
    uint8_t stuck[64], fresh[4] = { 1, 2, 3, 4 };
    memset(&h, 0, sizeof(h));
    h.rct_cutoff = 31; h.apt_window = 512; h.apt_cutoff = 330;
    memset(stuck, 0x42, sizeof(stuck));
    mrng_health_check(&h, stuck, sizeof(stuck));
    CHECK(h.tripped && mrng_health_check(&h, fresh, sizeof(fresh)) == 1,
          "T11 tripped state is sticky and short-circuits");
}

/* T12: zero-length local mix is a no-op on both pools. */
static void t12_zero_length_mix(void)
{
    mrng_ctx ctx;
    uint8_t before_sha[MRNG_STATE_SIZE], before_b2[MRNG_STATE_SIZE];
    mrng_init(&ctx);
    memcpy(before_sha, ctx.pool_sha, sizeof(before_sha));
    memcpy(before_b2, ctx.pool_b2, sizeof(before_b2));
    mrng_mix_local(&ctx, "", 0);
    CHECK(memcmp(before_sha, ctx.pool_sha, sizeof(before_sha)) == 0 &&
          memcmp(before_b2, ctx.pool_b2, sizeof(before_b2)) == 0 &&
          ctx.sources[MRNG_SRC_LOCAL].bytes_contributed == 0,
          "T12 zero-length contribution is a no-op");
    mrng_destroy(&ctx);
}

/* T13: out-of-range ids and the LOCAL-source guard are safe no-ops. */
static void t13_id_guards(void)
{
    mrng_ctx ctx;
    mrng_init(&ctx);
    mrng_set_credit(&ctx, (mrng_source_id)MRNG_MAX_SOURCES, 999);
    mrng_set_enabled(&ctx, (mrng_source_id)MRNG_MAX_SOURCES, 0);
    mrng_set_enabled(&ctx, MRNG_SRC_LOCAL, 0); /* guarded: stays enabled */
    CHECK(ctx.sources[MRNG_SRC_LOCAL].enabled == 1,
          "T13 LOCAL source cannot be disabled; bad ids are no-ops");
    mrng_destroy(&ctx);
}

/* T14: a failed self-test is a hard stop for both seed and generate. */
static void t14_selftest_gate(void)
{
    mrng_ctx ctx;
    uint8_t buf[16];
    mrng_init(&ctx);
    ctx.selftest_ok = 0;              /* simulate KAT failure */
    CHECK(mrng_seed(&ctx, 10) == -1,
          "T14 seed refuses when self-test failed");
    ctx.seeded = 1;                    /* even 'seeded' cannot override it */
    CHECK(mrng_generate(&ctx, buf, sizeof(buf)) != 0,
          "T14 generate refuses when self-test failed");
    mrng_destroy(&ctx);
}

/* T15: with every collector disabled, seed reports dead-pool (-2)
 * instead of spinning. */
static void t15_no_collectors(void)
{
    mrng_ctx ctx;
    mrng_init(&ctx);
    mrng_set_enabled(&ctx, MRNG_SRC_OS, 0);
    mrng_set_enabled(&ctx, MRNG_SRC_JITTER, 0);
    mrng_set_enabled(&ctx, MRNG_SRC_HWRNG, 0);
    mrng_set_enabled(&ctx, MRNG_SRC_ENV, 0);
    mrng_set_enabled(&ctx, MRNG_SRC_SCHED, 0);
    CHECK(mrng_seed(&ctx, 10) == -2,
          "T15 seed fails fast with no live collectors");
    mrng_destroy(&ctx);
}

/* T16: accessors and the status report, including truncation handling
 * and the TRIPPED marker. */
static void t16_report(void)
{
    mrng_ctx ctx;
    char big[2048], tiny[8], one[1];
    uint8_t stuck[64];
    mrng_init(&ctx);
    mrng_seed(&ctx, 200);

    CHECK(mrng_credited_bits(&ctx) >= mrng_credited_bits_worst_case(&ctx),
          "T16 total credited >= worst-case credited");

    /* Trip LOCAL so the report exercises the TRIPPED branch. */
    mrng_set_credit(&ctx, MRNG_SRC_LOCAL, 128);
    memset(stuck, 0, sizeof(stuck));
    mrng_mix_local(&ctx, stuck, sizeof(stuck));

    mrng_report(&ctx, big, sizeof(big));
    CHECK(strstr(big, "survives-worst-source=YES") != NULL &&
          strstr(big, "TRIPPED") != NULL,
          "T16 report shows falsifier verdict and tripped source");

    mrng_report(&ctx, tiny, sizeof(tiny));
    mrng_report(&ctx, one, sizeof(one));
    CHECK(tiny[sizeof(tiny) - 1] == '\0' && one[0] == '\0',
          "T16 report never overruns or leaves buffers unterminated");
    mrng_destroy(&ctx);
}

/* T17: seed is idempotent - a second call succeeds immediately at round
 * zero without gathering. */
static void t17_seed_idempotent(void)
{
    mrng_ctx ctx;
    uint64_t mixes;
    mrng_init(&ctx);
    mrng_seed(&ctx, 200);
    mixes = ctx.mix_counter;
    CHECK(mrng_seed(&ctx, 200) == 0 && ctx.mix_counter == mixes,
          "T17 re-seed with satisfied condition gathers nothing");
    mrng_destroy(&ctx);
}


/* T18: THE COMBINER FALSIFIER. Recompute both per-primitive PRF streams
 * independently and verify the emitted block is exactly their XOR - and
 * that it equals neither stream alone. This proves structurally that no
 * single hash family determines the output: an adversary owning SHA-2
 * outright still faces the BLAKE2s mask, and vice versa. If someone
 * quietly reworks mrng_generate() to lean on one primitive, this goes
 * red. */
static void t18_xor_combiner(void)
{
    static const char L_SHA[] = "mrng.sha2.output.v2";
    static const char L_B2[]  = "mrng.b2s.output.v2";
    mrng_ctx ctx;
    uint8_t key_sha[MRNG_STATE_SIZE], key_b2[MRNG_STATE_SIZE];
    uint8_t msg_sha[sizeof(L_SHA) + 16], msg_b2[sizeof(L_B2) + 16];
    uint8_t bs[32], bb[32], expect[32], got[32];
    uint64_t ctr, blk = 0;
    int i;

    mrng_init(&ctx);
    if (mrng_seed(&ctx, 200) != 0) {
        CHECK(0, "T18 (seed failed; cannot run combiner falsifier)");
        return;
    }
    memcpy(key_sha, ctx.key_sha, sizeof(key_sha));
    memcpy(key_b2, ctx.key_b2, sizeof(key_b2));
    ctr = ctx.out_counter;

    memcpy(msg_sha, L_SHA, sizeof(L_SHA));
    memcpy(msg_sha + sizeof(L_SHA), &ctr, 8);
    memcpy(msg_sha + sizeof(L_SHA) + 8, &blk, 8);
    hmac_sha256(key_sha, sizeof(key_sha), msg_sha, sizeof(msg_sha), bs);

    memcpy(msg_b2, L_B2, sizeof(L_B2));
    memcpy(msg_b2 + sizeof(L_B2), &ctr, 8);
    memcpy(msg_b2 + sizeof(L_B2) + 8, &blk, 8);
    blake2s_keyed(key_b2, sizeof(key_b2), msg_b2, sizeof(msg_b2), bb);

    for (i = 0; i < 32; i++)
        expect[i] = bs[i] ^ bb[i];

    mrng_generate(&ctx, got, sizeof(got));
    CHECK(memcmp(got, expect, 32) == 0,
          "T18 FALSIFIER: output is exactly HMAC-SHA-256 XOR BLAKE2s");
    CHECK(memcmp(got, bs, 32) != 0 && memcmp(got, bb, 32) != 0,
          "T18 FALSIFIER: output equals neither primitive's stream alone");
    mrng_destroy(&ctx);
}

/* T19: the entropy estimator is a working falsifier - deterministic
 * streams measure at (near) zero, uniform streams measure high. If the
 * estimator ever "certifies" a dead source, credit derivation is
 * broken at the root. */
static void t19_estimator(void)
{
    static uint8_t buf[8192];
    size_t i;
    uint32_t h;

    memset(buf, 0x42, sizeof(buf));
    CHECK(mrng_est_minentropy_x256(buf, sizeof(buf)) == 0,
          "T19 estimator: constant stream measures 0 bits");

    for (i = 0; i < sizeof(buf); i++)
        buf[i] = (uint8_t)i;
    CHECK(mrng_est_minentropy_x256(buf, sizeof(buf)) == 0,
          "T19 estimator: counter/ramp measures 0 bits");

    for (i = 0; i < sizeof(buf); i++)
        buf[i] = (i & 1) ? 0x55 : 0xAA;
    CHECK(mrng_est_minentropy_x256(buf, sizeof(buf)) == 0,
          "T19 estimator: period-2 alternator measures 0 bits");

    {
        uint32_t x = 0x2545f491u;
        for (i = 0; i < sizeof(buf); i++) {
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            buf[i] = (uint8_t)(x >> 24);
        }
    }
    h = mrng_est_minentropy_x256(buf, sizeof(buf));
    CHECK(h > 4 * 256,
          "T19 estimator: uniform-looking stream measures > 4 b/sample");

    CHECK(mrng_est_minentropy_x256(buf, MRNG_EST_MIN_SAMPLES - 1) == 0,
          "T19 estimator: too few samples yields zero (no free credit)");
}

/* T20: measurement gates credit. After seeding, the raw sources carry a
 * measured estimate, and their effective rate never exceeds the static
 * ceiling - the table is a cap, not a grant. */
static void t20_assessment_gates_credit(void)
{
    mrng_ctx ctx;
    mrng_init(&ctx);
    if (mrng_seed(&ctx, 200) != 0) {
        CHECK(0, "T20 (seed failed; cannot check assessment)");
        return;
    }
    CHECK(ctx.assessed,
          "T20 raw sources are assessed before seeding completes");
    CHECK(ctx.sources[MRNG_SRC_JITTER].credit_per_byte_x256 <=
              ctx.sources[MRNG_SRC_JITTER].credit_ceiling_x256 &&
          ctx.sources[MRNG_SRC_SCHED].credit_per_byte_x256 <=
              ctx.sources[MRNG_SRC_SCHED].credit_ceiling_x256,
          "T20 effective rate never exceeds the static ceiling");
    CHECK(ctx.sources[MRNG_SRC_JITTER].measured_H_x256 > 0,
          "T20 live jitter source carries a nonzero measured estimate");
    mrng_destroy(&ctx);
}

/* T21: STRICT-MODE FALSIFIER. Entropy-bounded output must refuse when
 * the fresh harvest cannot survive the worst-source rule, exactly like
 * seeding - and succeed when it can. */
static void t21_strict_mode(void)
{
    mrng_ctx ctx;
    uint8_t out[8];
    mrng_init(&ctx);
    if (mrng_seed(&ctx, 200) != 0) {
        CHECK(0, "T21 (seed failed; cannot run strict falsifier)");
        return;
    }
    CHECK(mrng_generate_strict(&ctx, out, sizeof(out), 512) == 0,
          "T21 strict generate succeeds with live credited sources");

    /* Now make OS the only credited source: fresh worst-case credit is
     * structurally zero, so strict output must refuse forever. */
    mrng_set_credit(&ctx, MRNG_SRC_JITTER, 0);
    mrng_set_credit(&ctx, MRNG_SRC_SCHED, 0);
    CHECK(mrng_generate_strict(&ctx, out, sizeof(out), 16) == -3,
          "T21 FALSIFIER: strict refuses when fresh entropy cannot "
          "survive the worst source");
    mrng_destroy(&ctx);
}

/* T22: auto-reseed. Once the output interval is crossed, generate folds
 * a fresh gather into the pools (mix counter advances) instead of
 * running as a pure deterministic expander. */
static void t22_auto_reseed(void)
{
    mrng_ctx ctx;
    uint8_t out[64];
    uint64_t mixes;
    mrng_init(&ctx);
    if (mrng_seed(&ctx, 200) != 0) {
        CHECK(0, "T22 (seed failed; cannot check auto-reseed)");
        return;
    }
    mrng_set_reseed_interval(&ctx, 16);
    mrng_generate(&ctx, out, sizeof(out));  /* crosses the interval */
    mixes = ctx.mix_counter;
    mrng_generate(&ctx, out, sizeof(out));  /* must gather + fold first */
    CHECK(ctx.mix_counter > mixes,
          "T22 auto-reseed gathers fresh entropy past the interval");
    mrng_destroy(&ctx);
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
    t10_sha256_edges();
    t11_health_reentry();
    t12_zero_length_mix();
    t13_id_guards();
    t14_selftest_gate();
    t15_no_collectors();
    t16_report();
    t17_seed_idempotent();
    t18_xor_combiner();
    t19_estimator();
    t20_assessment_gates_credit();
    t21_strict_mode();
    t22_auto_reseed();
    printf("===============\n%s (%d failure%s)\n",
           failures ? "FAILED" : "ALL TESTS PASSED",
           failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
