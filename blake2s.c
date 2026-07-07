/*
 * blake2s.c - Self-contained BLAKE2s (RFC 7693), sequential mode, keyed
 *             and unkeyed. See blake2s.h for its role in MRNG.
 *
 * SPDX-License-Identifier: MIT
 */

#include "blake2s.h"

#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

/* Same initialization constants as SHA-256 (fractional square roots of
 * the first eight primes); the shared constants are a numeric
 * coincidence of provenance, not shared structure - the compression
 * function is the ChaCha quarter-round core, unrelated to SHA-2. */
static const uint32_t B2S_IV[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

static const uint8_t B2S_SIGMA[10][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
};

#define B2S_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

#define B2S_G(v, a, b, c, d, x, y) do {                       \
    v[a] += v[b] + (x); v[d] = B2S_ROTR(v[d] ^ v[a], 16);     \
    v[c] += v[d];       v[b] = B2S_ROTR(v[b] ^ v[c], 12);     \
    v[a] += v[b] + (y); v[d] = B2S_ROTR(v[d] ^ v[a],  8);     \
    v[c] += v[d];       v[b] = B2S_ROTR(v[b] ^ v[c],  7);     \
} while (0)

static uint32_t b2s_load32(const uint8_t *p)
{
    return (uint32_t)p[0]        | ((uint32_t)p[1] << 8) |
          ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void b2s_store32(uint8_t *p, uint32_t w)
{
    p[0] = (uint8_t)(w);       p[1] = (uint8_t)(w >> 8);
    p[2] = (uint8_t)(w >> 16); p[3] = (uint8_t)(w >> 24);
}

static void b2s_memwipe(void *p, size_t n)
{
#ifdef __KERNEL__
    memzero_explicit(p, n);
#else
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--)
        *v++ = 0;
#endif
}

static void b2s_compress(blake2s_ctx *ctx,
                         const uint8_t block[BLAKE2S_BLOCK_SIZE], int final)
{
    uint32_t v[16], m[16];
    int i, r;

    for (i = 0; i < 16; i++)
        m[i] = b2s_load32(block + 4 * i);
    for (i = 0; i < 8; i++) {
        v[i] = ctx->h[i];
        v[i + 8] = B2S_IV[i];
    }
    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    if (final)
        v[14] = ~v[14];

    for (r = 0; r < 10; r++) {
        const uint8_t *s = B2S_SIGMA[r];
        B2S_G(v, 0, 4,  8, 12, m[s[ 0]], m[s[ 1]]);
        B2S_G(v, 1, 5,  9, 13, m[s[ 2]], m[s[ 3]]);
        B2S_G(v, 2, 6, 10, 14, m[s[ 4]], m[s[ 5]]);
        B2S_G(v, 3, 7, 11, 15, m[s[ 6]], m[s[ 7]]);
        B2S_G(v, 0, 5, 10, 15, m[s[ 8]], m[s[ 9]]);
        B2S_G(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        B2S_G(v, 2, 7,  8, 13, m[s[12]], m[s[13]]);
        B2S_G(v, 3, 4,  9, 14, m[s[14]], m[s[15]]);
    }

    for (i = 0; i < 8; i++)
        ctx->h[i] ^= v[i] ^ v[i + 8];

    b2s_memwipe(v, sizeof(v));
    b2s_memwipe(m, sizeof(m));
}

static void b2s_count(blake2s_ctx *ctx, uint32_t inc)
{
    ctx->t[0] += inc;
    if (ctx->t[0] < inc)
        ctx->t[1]++;
}

int blake2s_init(blake2s_ctx *ctx, const void *key, size_t keylen)
{
    int i;

    if (keylen > BLAKE2S_KEY_SIZE)
        return -1;

    for (i = 0; i < 8; i++)
        ctx->h[i] = B2S_IV[i];
    /* Parameter block, sequential mode: digest_length = 32, key_length,
     * fanout = 1, depth = 1, all other fields zero. */
    ctx->h[0] ^= 0x01010000u ^ ((uint32_t)keylen << 8) ^ BLAKE2S_OUT_SIZE;
    ctx->t[0] = ctx->t[1] = 0;
    ctx->buflen = 0;
    memset(ctx->buf, 0, sizeof(ctx->buf));

    if (keylen > 0) {
        /* Keyed mode: the key, zero-padded to a full block, is the first
         * message block. If no message follows it is the final block;
         * buffering handles both cases uniformly. */
        memcpy(ctx->buf, key, keylen);
        ctx->buflen = BLAKE2S_BLOCK_SIZE;
    }
    return 0;
}

void blake2s_update(blake2s_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;

    while (len > 0) {
        size_t take;

        /* A full buffer is compressed only when more input arrives, so
         * the final block (which needs the finalization flag) always
         * stays buffered. */
        if (ctx->buflen == BLAKE2S_BLOCK_SIZE) {
            b2s_count(ctx, BLAKE2S_BLOCK_SIZE);
            b2s_compress(ctx, ctx->buf, 0);
            ctx->buflen = 0;
        }

        take = BLAKE2S_BLOCK_SIZE - ctx->buflen;
        if (take > len)
            take = len;
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += take;
        p += take;
        len -= take;
    }
}

void blake2s_final(blake2s_ctx *ctx, uint8_t out[BLAKE2S_OUT_SIZE])
{
    int i;

    b2s_count(ctx, (uint32_t)ctx->buflen);
    memset(ctx->buf + ctx->buflen, 0, BLAKE2S_BLOCK_SIZE - ctx->buflen);
    b2s_compress(ctx, ctx->buf, 1);

    for (i = 0; i < 8; i++)
        b2s_store32(out + 4 * i, ctx->h[i]);

    b2s_memwipe(ctx, sizeof(*ctx));
}

void blake2s(const void *data, size_t len, uint8_t out[BLAKE2S_OUT_SIZE])
{
    blake2s_ctx ctx;
    blake2s_init(&ctx, 0, 0);
    blake2s_update(&ctx, data, len);
    blake2s_final(&ctx, out);
}

void blake2s_keyed(const void *key, size_t keylen,
                   const void *msg, size_t msglen,
                   uint8_t out[BLAKE2S_OUT_SIZE])
{
    blake2s_ctx ctx;
    blake2s_init(&ctx, key, keylen);
    blake2s_update(&ctx, msg, msglen);
    blake2s_final(&ctx, out);
}

/* ------------------------------------------------------------------ */
/* Known-answer self-test                                             */
/*                                                                    */
/* Vectors: RFC 7693 appendix A ("abc"), the canonical unkeyed empty  */
/* digest, and the official BLAKE2 KAT for keyed mode (key = 00..1f), */
/* cross-checked against an independent implementation.               */
/* ------------------------------------------------------------------ */

int blake2s_selftest(void)
{
    static const uint8_t v_empty[BLAKE2S_OUT_SIZE] = {
        0x69, 0x21, 0x7a, 0x30, 0x79, 0x90, 0x80, 0x94,
        0xe1, 0x11, 0x21, 0xd0, 0x42, 0x35, 0x4a, 0x7c,
        0x1f, 0x55, 0xb6, 0x48, 0x2c, 0xa1, 0xa5, 0x1e,
        0x1b, 0x25, 0x0d, 0xfd, 0x1e, 0xd0, 0xee, 0xf9
    };
    static const uint8_t v_abc[BLAKE2S_OUT_SIZE] = {
        0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2,
        0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb, 0x45, 0x2f,
        0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
        0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82
    };
    /* Official BLAKE2s KAT, first entry: key = 00..1f, empty message. */
    static const uint8_t v_keyed_empty[BLAKE2S_OUT_SIZE] = {
        0x48, 0xa8, 0x99, 0x7d, 0xa4, 0x07, 0x87, 0x6b,
        0x3d, 0x79, 0xc0, 0xd9, 0x23, 0x25, 0xad, 0x3b,
        0x89, 0xcb, 0xb7, 0x54, 0xd8, 0x6a, 0xb7, 0x1a,
        0xee, 0x04, 0x7a, 0xd3, 0x45, 0xfd, 0x2c, 0x49
    };
    /* key = 00..1f, msg[i] = (i*251 + 13) & 0xff for i in 0..254
     * (odd length: exercises multi-block keyed hashing with a partial
     * final block). */
    static const uint8_t v_keyed_255[BLAKE2S_OUT_SIZE] = {
        0xd5, 0x7f, 0x5a, 0xd9, 0x93, 0xc4, 0xc4, 0xcd,
        0x9f, 0x8e, 0x8d, 0xce, 0xd3, 0x5d, 0x5f, 0x8b,
        0xea, 0x8d, 0xa0, 0x2f, 0x94, 0x7b, 0x82, 0x53,
        0x9a, 0xdd, 0x08, 0x7c, 0x7d, 0x96, 0xae, 0x0f
    };
    uint8_t key[BLAKE2S_KEY_SIZE], msg[255], d[BLAKE2S_OUT_SIZE];
    size_t i;

    blake2s("", 0, d);
    if (memcmp(d, v_empty, sizeof(d)) != 0)
        return -1;

    blake2s("abc", 3, d);
    if (memcmp(d, v_abc, sizeof(d)) != 0)
        return -2;

    for (i = 0; i < sizeof(key); i++)
        key[i] = (uint8_t)i;
    blake2s_keyed(key, sizeof(key), "", 0, d);
    if (memcmp(d, v_keyed_empty, sizeof(d)) != 0)
        return -3;

    for (i = 0; i < sizeof(msg); i++)
        msg[i] = (uint8_t)(i * 251 + 13);
    blake2s_keyed(key, sizeof(key), msg, sizeof(msg), d);
    if (memcmp(d, v_keyed_255, sizeof(d)) != 0)
        return -4;

    /* Streaming must equal one-shot across irregular chunk boundaries
     * (1-byte, block-aligned, block-straddling). */
    {
        blake2s_ctx c;
        uint8_t d2[BLAKE2S_OUT_SIZE];
        static const size_t chunks[] = { 1, 3, 60, 64, 65, 62 };
        size_t off = 0;
        blake2s_init(&c, key, sizeof(key));
        for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
            blake2s_update(&c, msg + off, chunks[i]);
            off += chunks[i];
        }
        blake2s_final(&c, d2);
        if (memcmp(d, d2, sizeof(d)) != 0)
            return -5;
    }

    return 0;
}
