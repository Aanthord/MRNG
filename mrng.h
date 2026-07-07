/*
 * mrng.h - MRNG: Multi-source Random Number Generator with zero-trust
 *          entropy credit accounting.
 *
 * DESIGN DOCTRINE (falsified by default):
 *
 *   1. No single entropy source is trusted. Every source is treated as
 *      potentially hostile: biased, backdoored, observable, or replayable.
 *
 *   2. Security must hold under the adversary model "any ONE source is
 *      fully adversarial (its output is chosen by the attacker)". This is
 *      enforced STRUCTURALLY, not aspirationally: the pool refuses to emit
 *      until credited entropy remains >= the security threshold even after
 *      zeroing the single highest-credited source. See
 *      MRNG_CREDIT_SURVIVES_WORST_SOURCE.
 *
 *   3. Hardware RNG instructions (RDSEED/RDRAND) are MIXED IN but CREDITED
 *      AT ZERO by default. A backdoored on-die RNG cannot reduce security
 *      below the software floor, because contributory mixing through a
 *      cryptographic extractor means a hostile input cannot cancel honest
 *      inputs (it would need to invert/predict BOTH chains' PRFs -
 *      HMAC-SHA-256 and keyed BLAKE2s - to do so).
 *
 *   4. Statistical tests cannot prove randomness; they can only falsify a
 *      source. Continuous health tests (SP 800-90B 4.4: repetition count
 *      test + adaptive proportion test) run per-source. A tripped source's
 *      credit is revoked; its bytes are still mixed (they can't hurt) but
 *      they no longer count toward the threshold.
 *
 *   5. Output is computed via extract-then-expand with a forward ratchet:
 *      compromise of the pool state at time T does not reveal outputs
 *      before T (backtracking resistance), and reseeding restores
 *      security after T (prediction resistance given fresh entropy).
 *
 *   6. No single cryptographic PRIMITIVE is trusted either. The doctrine
 *      that applies to entropy sources applies to the hash functions
 *      standing between the pool and the output: a standardized primitive
 *      is a design you did not audit, from a process you did not control.
 *      MRNG therefore runs TWO fully independent chains through every
 *      operation - mixing, extraction, expansion, ratchet:
 *
 *        chain A: HMAC-SHA-256   (FIPS 180-4/198-1; Merkle-Damgard;
 *                                 NSA design, NIST standardization)
 *        chain B: keyed BLAKE2s  (RFC 7693; ChaCha/ARX core, HAIFA-style
 *                                 counter; academic design lineage,
 *                                 outside the NSA/NIST pipeline)
 *
 *      Every collected byte is absorbed by BOTH chains, and every output
 *      block is the XOR of the two chains' PRF streams under independent
 *      keys - the classic robust PRF combiner. Predicting output requires
 *      breaking BOTH families simultaneously; a catastrophic failure of
 *      either one (structural break, hidden weakness, backdoored
 *      constants) leaves the generator exactly as strong as the survivor.
 *      Deliberately NOT SHA-3/Keccak and NOT AES anywhere: the second
 *      primitive must come from an unrelated design family AND an
 *      unrelated selection process, or the hedge is theater.
 *
 *   7. Entropy claims are MEASURED, not assumed. Raw noise sources are
 *      assessed at first seeding with an SP 800-90B min-entropy
 *      estimate over their raw samples; the static credit rate is only
 *      a ceiling, and the effective rate is the measured floor divided
 *      by a safety factor. Raw samples are exportable for independent
 *      offline assessment (mrng_collect_raw / CLI --raw). Measurement
 *      can falsify a source's claim; nothing can certify it.
 *
 * WHAT THIS IS NOT:
 *   - Not a NIST-validated DRBG. The construction is conservative and
 *     standard (extract/expand, PRF combiner, 90B-style health tests) but
 *     the module itself has not been through CAVP/CMVP. For validated
 *     deployments, use this as the seeding layer in front of a validated
 *     DRBG.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef MRNG_H
#define MRNG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Constants                                                          */
/* ------------------------------------------------------------------ */

/* Security threshold in bits of credited min-entropy required before the
 * pool is willing to emit output. 256 bits, and it must survive the
 * worst-source-hostile test (see below). */
#define MRNG_SECURITY_BITS 256

/* Chaining-value size PER CHAIN (SHA-256 and BLAKE2s both emit 32 bytes;
 * each of the two primitive chains keeps its own pool and output key of
 * this size). */
#define MRNG_STATE_SIZE 32

/* Maximum number of registered sources. */
#define MRNG_MAX_SOURCES 8

/* ------------------------------------------------------------------ */
/* Source identifiers (built-in collectors)                           */
/* ------------------------------------------------------------------ */

typedef enum {
    MRNG_SRC_OS       = 0,  /* getrandom(2) / /dev/urandom               */
    MRNG_SRC_JITTER   = 1,  /* CPU timing-jitter harvester (software).
                               RAW samples - no hash conditioning - so the
                               health tests see the noise source itself   */
    MRNG_SRC_HWRNG    = 2,  /* RDSEED/RDRAND if present. CREDIT: ZERO     */
    MRNG_SRC_ENV      = 3,  /* environmental trace: pids, clocks, ASLR.
                               CREDIT: ZERO (binding/trace only)          */
    MRNG_SRC_LOCAL    = 4,  /* caller-supplied contributory secret.
                               CREDIT: ZERO by default (caller may raise) */
    MRNG_SRC_SCHED    = 5,  /* timer/scheduler noise: measured latency of
                               short clock_nanosleep(2) calls. RAW samples.
                               Different noise mechanism from JITTER
                               (timer interrupt + scheduler + power state
                               vs. microarchitectural execution timing)   */
    MRNG_SRC__COUNT   = 6
} mrng_source_id;

/* ------------------------------------------------------------------ */
/* Per-source credit policy                                           */
/* ------------------------------------------------------------------ */

/* Credited min-entropy, expressed in BITS PER BYTE OF INPUT, scaled by
 * 256 for fixed-point: credited_bits = bytes * credit_x256 / 256, so
 * 2048 = full credit (8 bits/byte), 256 = 1 bit/byte, 0 = zero credit.
 *
 * For the raw noise sources (JITTER, SCHED) the static rate below is a
 * CEILING, not a grant: at first seeding each raw source is assessed -
 * a block of raw samples is measured with the SP 800-90B most-common-
 * value estimate (est90b.h) and the effective rate becomes
 *     min(ceiling, measured_minentropy / MRNG_EST_SAFETY_DIV).
 * A source whose raw samples measure at ~0 bits (stuck clock, coarse
 * timer, deterministic pattern) earns ~0 credit regardless of the
 * table. Measurement can only lower trust, never raise it.
 *
 * Defaults (ceilings) are deliberately conservative:
 *   OS:      128/256  (0.5 bits per byte, 1/16 of face value)
 *   JITTER:   16/256  (1/16 bit per RAW timing sample, ceiling)
 *   SCHED:    16/256  (1/16 bit per RAW latency sample, ceiling)
 *   HWRNG:     0      - mixed, never credited
 *   ENV:       0      - mixed, never credited
 *   LOCAL:     0      - mixed, never credited unless caller overrides
 */
#define MRNG_CREDIT_FULL 2048

/* Safety divisor applied to measured min-entropy when deriving a raw
 * source's effective credit rate. */
#define MRNG_EST_SAFETY_DIV 4

/* Raw samples collected per assessed source for the startup estimate. */
#define MRNG_ASSESS_SAMPLES 2048

/* Auto-reseed: after this many output bytes, mrng_generate() folds a
 * fresh gather round into both chains and re-derives the output keys
 * (opportunistic prediction resistance; use mrng_generate_strict() for
 * guaranteed fresh-entropy backing). Configurable per context. */
#define MRNG_RESEED_INTERVAL_DEFAULT (1024u * 1024u)

/* Oversampling factor for strict mode: fresh worst-case credited bits
 * gathered within the call must be >= 2x the bits emitted. */
#define MRNG_STRICT_OVERSAMPLE 2

/* ------------------------------------------------------------------ */
/* Health test state (SP 800-90B section 4.4, per source)             */
/* ------------------------------------------------------------------ */

typedef struct {
    /* Repetition Count Test */
    uint8_t  rct_last;
    uint32_t rct_run;
    uint32_t rct_cutoff;
    /* Adaptive Proportion Test */
    uint8_t  apt_ref;
    uint32_t apt_count;
    uint32_t apt_window_pos;
    uint32_t apt_cutoff;
    uint32_t apt_window;
    /* Status */
    int      tripped;      /* nonzero => source failed a health test */
    int      initialized;
} mrng_health;

/* ------------------------------------------------------------------ */
/* Source descriptor                                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    const char  *name;
    uint32_t     credit_per_byte_x256; /* effective rate (post-assessment)*/
    uint32_t     credit_ceiling_x256;  /* static ceiling for raw sources  */
    uint32_t     measured_H_x256;      /* startup estimate, bits/sample   */
    uint64_t     bytes_contributed;
    uint64_t     credited_bits_x256;   /* accumulated credit, fixed-point */
    uint64_t     epoch_credited_x256;  /* fresh credit in current strict
                                          epoch (see generate_strict)     */
    mrng_health  health;
    int          present;              /* collector available at runtime  */
    int          enabled;
    int          assess;               /* raw source: measure before trust */
} mrng_source;

/* ------------------------------------------------------------------ */
/* Generator state                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
    /* Two fully independent primitive chains. Chain A: HMAC-SHA-256.
     * Chain B: keyed BLAKE2s. Both absorb every input; output is the
     * XOR of both PRF streams. */
    uint8_t      pool_sha[MRNG_STATE_SIZE]; /* chain A mixing value   */
    uint8_t      pool_b2[MRNG_STATE_SIZE];  /* chain B mixing value   */
    uint8_t      key_sha[MRNG_STATE_SIZE];  /* chain A output/ratchet */
    uint8_t      key_b2[MRNG_STATE_SIZE];   /* chain B output/ratchet */
    uint64_t     mix_counter;
    uint64_t     out_counter;
    uint64_t     bytes_since_reseed;
    uint64_t     reseed_interval;         /* bytes; 0 disables auto-reseed */
    mrng_source  sources[MRNG_MAX_SOURCES];
    int          n_sources;
    int          seeded;                  /* threshold met (incl. falsifier) */
    int          selftest_ok;
    int          assessed;                /* startup estimates done          */
    int          hypervisor;              /* CPUID says we run virtualized   */
} mrng_ctx;

/* ------------------------------------------------------------------ */
/* API                                                                */
/* ------------------------------------------------------------------ */

/* Initialize the context, run the SHA-256/HMAC AND BLAKE2s known-answer
 * self-tests (both must pass - a broken primitive is a hard stop even
 * though its sibling would carry the combiner), register the built-in
 * sources, and detect hardware capabilities.
 * Returns 0 on success, nonzero on self-test failure. */
int mrng_init(mrng_ctx *ctx);

/* Mix caller-supplied contributory material (MRNG_SRC_LOCAL). This is the
 * mandatory local-mix hook: material the service/OS/hardware never saw.
 * Credited at zero unless mrng_set_credit() raised it. Always safe to call:
 * a hostile contribution cannot reduce pool entropy. */
void mrng_mix_local(mrng_ctx *ctx, const void *data, size_t len);

/* Override the credit rate for a source (fixed-point x256 per byte).
 * Use to (a) credit LOCAL material you can vouch for, or (b) run the
 * falsifier by zeroing a normally-credited source. Sets both the
 * effective rate and the ceiling: a startup assessment may still lower
 * the effective rate below this, never raise it above it. */
void mrng_set_credit(mrng_ctx *ctx, mrng_source_id id, uint32_t credit_x256);

/* Enable/disable a source's collector entirely. Disabled sources are
 * neither polled nor credited. */
void mrng_set_enabled(mrng_ctx *ctx, mrng_source_id id, int enabled);

/* Poll all enabled sources once, run health tests, mix, update credit.
 * Returns the number of sources that contributed this round. */
int mrng_gather(mrng_ctx *ctx);

/* Gather repeatedly until the seeding condition holds:
 *
 *     credited_bits(all sources) - credited_bits(max single source)
 *         >= MRNG_SECURITY_BITS
 *
 * i.e. the pool is seeded even if the single most-credited source turns
 * out to be fully adversarial. Returns 0 on success, nonzero if the
 * condition cannot be met within max_rounds. */
int mrng_seed(mrng_ctx *ctx, int max_rounds);

/* Generate output. Fails (nonzero) unless seeded. Applies the forward
 * ratchet after every call, and folds a fresh gather round into both
 * chains every reseed_interval output bytes (auto-reseed). */
int mrng_generate(mrng_ctx *ctx, void *out, size_t len);

/* STRICT (entropy-bounded) generate: true-RNG semantics. Gathers until
 * the fresh worst-case credited entropy accumulated WITHIN THIS CALL is
 * >= MRNG_STRICT_OVERSAMPLE x the requested bits - fresh credit counted
 * with the single largest fresh contributor zeroed, same falsifier as
 * seeding - then emits through the combiner and reseeds both chains.
 * Output is therefore never a pure DRBG expansion: every strict byte is
 * backed >= 2:1 by newly harvested, health-tested, measured entropy.
 * Slow by design. Returns 0 on success, -1 if unseeded/selftest failed,
 * -3 if the fresh-entropy condition cannot be met in max_rounds. */
int mrng_generate_strict(mrng_ctx *ctx, void *out, size_t len,
                         int max_rounds);

/* Set the auto-reseed interval in output bytes (0 disables). */
void mrng_set_reseed_interval(mrng_ctx *ctx, uint64_t bytes);

/* Collect up to len RAW bytes from one source's collector, bypassing
 * the pool entirely: no mixing, no credit, no health tests. Exposed so
 * raw noise can be exported for independent offline entropy assessment
 * (e.g. NIST SP 800-90B ea_non_iid). Returns bytes written; 0 for
 * MRNG_SRC_LOCAL or unavailable collectors. */
size_t mrng_collect_raw(mrng_ctx *ctx, mrng_source_id id,
                        uint8_t *buf, size_t len);

/* Total credited entropy (bits, rounded down), and the same figure with
 * the highest-credited source zeroed - the falsifier metric. */
uint64_t mrng_credited_bits(const mrng_ctx *ctx);
uint64_t mrng_credited_bits_worst_case(const mrng_ctx *ctx);

/* Nonzero iff the seeding condition holds under the worst-source-hostile
 * model. This is the structural falsifier, exposed as a queryable fact. */
int mrng_credit_survives_worst_source(const mrng_ctx *ctx);

/* Human-readable status report into buf (always NUL-terminated). */
void mrng_report(const mrng_ctx *ctx, char *buf, size_t buflen);

/* Wipe all secret state. */
void mrng_destroy(mrng_ctx *ctx);

/* Best-effort secure memory wipe (not optimized away). */
void mrng_memwipe(void *p, size_t n);

/* Advanced: run the SP 800-90B continuous health tests over a buffer of
 * raw samples. Exposed so the tests themselves are testable. Returns
 * nonzero once the state has tripped. */
int mrng_health_check(mrng_health *h, const uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* MRNG_H */
