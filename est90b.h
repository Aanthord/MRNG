/*
 * est90b.h - Min-entropy estimation for raw noise samples
 *            (SP 800-90B section 6.3.1, Most Common Value estimate).
 *
 * Role in MRNG: entropy credit is MEASURED, not assumed. A source's
 * credit rate is derived from an estimate of its raw samples' min-
 * entropy (with a 99%-confidence upper bound on the modal probability
 * and a further safety divisor applied by the caller), and clamped to
 * a static ceiling. A source whose samples measure at ~0 bits earns
 * ~0 credit no matter what its collector claims.
 *
 * The estimate runs over the sample stream AND its lag-1 delta stream,
 * taking the minimum: the delta pass catches ramps, counters, and
 * alternators whose marginal distribution looks uniform while being
 * serially deterministic.
 *
 * Estimation can only FALSIFY, never certify (a PRNG measures at full
 * entropy). It is a floor detector, layered under the health tests and
 * the worst-source-hostile credit accounting, not a proof of anything.
 *
 * Fixed point throughout, no libm, kernel-compatible.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef MRNG_EST90B_H
#define MRNG_EST90B_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stddef.h>
#include <stdint.h>
#endif

/* Minimum sample count for a meaningful estimate; below this the
 * estimator returns 0 (no credit can be derived from too little data). */
#define MRNG_EST_MIN_SAMPLES 128

/* Estimated min-entropy per 8-bit sample, in bits scaled by 256
 * (so 2048 = 8 bits/sample, 256 = 1 bit/sample, 0 = no entropy).
 * Conservative by construction: uses the 99%-confidence UPPER bound on
 * the most-common-value probability, rounds entropy DOWN, and takes
 * min(samples, lag-1 deltas). */
uint32_t mrng_est_minentropy_x256(const uint8_t *samples, size_t n);

#endif /* MRNG_EST90B_H */
