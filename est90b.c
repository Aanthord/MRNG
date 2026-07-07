/*
 * est90b.c - Min-entropy estimation (SP 800-90B 6.3.1 MCV estimate)
 *            in pure fixed-point arithmetic. See est90b.h.
 *
 * SPDX-License-Identifier: MIT
 */

#include "est90b.h"

#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

#define EST_ONE ((uint64_t)1 << 32) /* 1.0 in Q32 */
#define EST_H_MAX (8u * 256u)       /* 8 bits/sample ceiling, x256 */

/* Integer sqrt of a 128-bit value, classic digit-by-digit method
 * (result always fits in 64 bits). */
static uint64_t est_isqrt128(unsigned __int128 v)
{
    unsigned __int128 rem = 0, root = 0;
    int i;

    for (i = 0; i < 64; i++) {
        root <<= 1;
        rem = (rem << 2) | (v >> 126);
        v <<= 2;
        if (root + 1 <= rem) {
            rem -= root + 1;
            root += 2;
        }
    }
    return (uint64_t)(root >> 1);
}

/* -log2(p) for p in Q32 (0 < p <= 1.0), returned in bits x256, rounded
 * DOWN (conservative: never overstates entropy). Classic square-and-
 * compare fractional log2. */
static uint32_t est_neglog2_x256(uint64_t p_q32)
{
    uint32_t e = 0, frac = 0;
    uint64_t y;
    int i;

    if (p_q32 == 0)
        return EST_H_MAX;
    if (p_q32 >= EST_ONE)
        return 0;

    y = p_q32;
    while (y < EST_ONE) {          /* y = p * 2^e, brought into [1,2) */
        y <<= 1;
        e++;
        if (e >= 8)                 /* per-sample entropy caps at 8 bits */
            return EST_H_MAX;
    }
    for (i = 0; i < 8; i++) {       /* 8 fractional bits of log2(y) */
        y = (uint64_t)(((unsigned __int128)y * y) >> 32);
        frac <<= 1;
        if (y >= 2 * EST_ONE) {
            y >>= 1;
            frac |= 1u;
        }
    }
    /* -log2(p) = e - log2(y0), log2(y0) in [0,1) approximated from
     * below by frac/256, so subtracting frac rounds H upward by up to
     * 1/256; take one extra step down to stay conservative. */
    {
        uint32_t h = e * 256u - frac;
        return h > 0 ? h - 1u : 0u;
    }
}

/* MCV estimate over one byte stream: upper-bound the modal probability
 * at 99% confidence (p_u = p_hat + 2.576 * sqrt(p_hat(1-p_hat)/n)),
 * return H = -log2(p_u) in bits x256. */
static uint32_t est_mcv_x256(const uint8_t *s, size_t n)
{
    uint32_t count[256];
    uint32_t mode = 0;
    size_t i;
    uint64_t p_hat, var, sd, p_u;

    memset(count, 0, sizeof(count));
    for (i = 0; i < n; i++)
        count[s[i]]++;
    for (i = 0; i < 256; i++)
        if (count[i] > mode)
            mode = count[i];

    p_hat = (uint64_t)(((unsigned __int128)mode << 32) / n);      /* Q32 */
    var = (uint64_t)(((unsigned __int128)p_hat *
                      (EST_ONE - p_hat)) >> 32) / n;               /* Q32 */
    sd = est_isqrt128((unsigned __int128)var << 32);               /* Q32 */
    p_u = p_hat + (sd * 2576u) / 1000u;
    if (p_u > EST_ONE)
        p_u = EST_ONE;

    return est_neglog2_x256(p_u);
}

uint32_t mrng_est_minentropy_x256(const uint8_t *samples, size_t n)
{
    uint32_t h = 0;
    uint8_t delta[4096];
    size_t lag;

    if (n < MRNG_EST_MIN_SAMPLES)
        return 0;

    h = est_mcv_x256(samples, n);

    /* Delta passes at lags 1 and 2, over up to 4096 differences each:
     * lag 1 catches ramps and counters whose marginals look uniform,
     * lag 2 catches period-2 alternators (deterministic, yet 1 bit by
     * the marginal MCV). Longer periods are left to the continuous
     * health tests; the estimate is a floor detector, not a proof. */
    for (lag = 1; lag <= 2; lag++) {
        size_t i, m = n - lag;
        uint32_t hd;
        if (m > sizeof(delta))
            m = sizeof(delta);
        for (i = 0; i < m; i++)
            delta[i] = (uint8_t)(samples[i + lag] - samples[i]);
        hd = est_mcv_x256(delta, m);
        if (hd < h)
            h = hd;
    }

    return h;
}
