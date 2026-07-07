/*
 * blake2s.h - Self-contained BLAKE2s (RFC 7693), sequential mode, with
 *             native keyed (MAC/PRF) operation.
 *
 * Role in MRNG: the second, independent extraction/mixing primitive.
 * MRNG refuses to rest its security on any single hash family, so every
 * pool operation runs through BOTH HMAC-SHA-256 (FIPS 180-4/198-1,
 * Merkle-Damgard, NSA/NIST lineage) and keyed BLAKE2s (ChaCha/ARX
 * lineage, designed and analyzed outside the NIST/NSA pipeline), and
 * every output block is the XOR of the two PRF streams. Deliberately
 * NOT SHA-3/Keccak and NOT AES: the point of the second primitive is an
 * unrelated design family from an unrelated design process.
 *
 * No external dependencies; constant-time with respect to input data
 * (data-independent control flow and memory access).
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef MRNG_BLAKE2S_H
#define MRNG_BLAKE2S_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stddef.h>
#include <stdint.h>
#endif

#define BLAKE2S_BLOCK_SIZE 64
#define BLAKE2S_OUT_SIZE   32
#define BLAKE2S_KEY_SIZE   32 /* maximum key length */

typedef struct {
    uint32_t h[8];
    uint32_t t[2];                     /* 64-bit message byte counter    */
    uint8_t  buf[BLAKE2S_BLOCK_SIZE];  /* pending (possibly final) block */
    size_t   buflen;
} blake2s_ctx;

/* Initialize for a 32-byte digest. keylen == 0 selects the unkeyed hash;
 * 1..32 selects native keyed mode (the RFC 7693 MAC/PRF construction).
 * Returns 0 on success, nonzero on bad key length. */
int blake2s_init(blake2s_ctx *ctx, const void *key, size_t keylen);

void blake2s_update(blake2s_ctx *ctx, const void *data, size_t len);
void blake2s_final(blake2s_ctx *ctx, uint8_t out[BLAKE2S_OUT_SIZE]);

/* One-shot conveniences. */
void blake2s(const void *data, size_t len, uint8_t out[BLAKE2S_OUT_SIZE]);
void blake2s_keyed(const void *key, size_t keylen,
                   const void *msg, size_t msglen,
                   uint8_t out[BLAKE2S_OUT_SIZE]);

/* Known-answer self-test (RFC 7693 / official BLAKE2 KAT vectors,
 * keyed and unkeyed). Returns 0 on pass, nonzero on failure. */
int blake2s_selftest(void);

#endif /* MRNG_BLAKE2S_H */
