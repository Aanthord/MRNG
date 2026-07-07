/*
 * sha256.h - Self-contained SHA-256 (FIPS 180-4)
 *
 * Used as the extraction and mixing function for MRNG. No external
 * dependencies; constant-time with respect to input data (data-independent
 * control flow and memory access).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef MRNG_SHA256_H
#define MRNG_SHA256_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stddef.h>
#include <stdint.h>
#endif

#define SHA256_BLOCK_SIZE  64
#define SHA256_DIGEST_SIZE 32

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[SHA256_BLOCK_SIZE];
    size_t   buflen;
} sha256_ctx;

void sha256_init(sha256_ctx *ctx);
void sha256_update(sha256_ctx *ctx, const void *data, size_t len);
void sha256_final(sha256_ctx *ctx, uint8_t out[SHA256_DIGEST_SIZE]);

/* One-shot convenience. */
void sha256(const void *data, size_t len, uint8_t out[SHA256_DIGEST_SIZE]);

/* HMAC-SHA256 (FIPS 198-1), used for HKDF-style extract/expand. */
void hmac_sha256(const void *key, size_t keylen,
                 const void *msg, size_t msglen,
                 uint8_t out[SHA256_DIGEST_SIZE]);

/* Known-answer self-test. Returns 0 on pass, nonzero on failure. */
int sha256_selftest(void);

#endif /* MRNG_SHA256_H */
