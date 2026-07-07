/*
 * tests/interleave_control.c - battery falsifier control: interleaving
 * hides structure, it does not remove it.
 *
 * Emits to stdout, deterministically:
 *
 *   combined   - five streams bit-interleaved as B1 C1 A1 D1 E1,
 *                B2 C2 A2 D2 E2, ... where A is RANDU (catastrophically
 *                structured, but ~50/50 balanced in its top bits) and
 *                B,C,D,E are SplitMix64 (passes the battery). The
 *                combined stream is EXPECTED TO PASS the battery: the
 *                structure is out of the tests' coordinate frame.
 *
 *   extracted  - the same combined stream sampled at stride 5, phase 2:
 *                bit-exact recovery of the RANDU stream. EXPECTED TO
 *                FAIL the battery.
 *
 * Together they are the permanent demonstration that a clean battery
 * verdict certifies nothing: the identical bytes both pass (as emitted)
 * and fail (as sampled by anyone who knows the public interleave
 * pattern). Structure must be destroyed by a keyed extractor, not
 * relocated by a permutation. See "Validation pipeline" in README.md.
 *
 * Test-only artifact. Never ships in a package.
 *
 * SPDX-License-Identifier: MIT
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define STREAM_BYTES (4u * 1024 * 1024) /* per component stream */

static uint64_t sm_state;

static uint8_t splitmix_byte(void)
{
    static int have;
    static uint64_t cur;
    uint8_t b;

    if (!have) {
        uint64_t z = (sm_state += 0x9e3779b97f4a7c15ull);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
        cur = z ^ (z >> 31);
        have = 8;
    }
    b = (uint8_t)cur;
    cur >>= 8;
    have--;
    return b;
}

static int getbit(const uint8_t *s, size_t i)
{
    return (s[i >> 3] >> (7 - (i & 7))) & 1;
}

static void setbit(uint8_t *s, size_t i, int v)
{
    if (v)
        s[i >> 3] |= (uint8_t)(0x80u >> (i & 7));
}

static uint8_t A[STREAM_BYTES], B[STREAM_BYTES], C[STREAM_BYTES],
               D[STREAM_BYTES], E[STREAM_BYTES];
static uint8_t comb[5u * STREAM_BYTES];

int main(int argc, char **argv)
{
    uint32_t x = 1;
    size_t i;
    int extracted;

    if (argc != 2 || (strcmp(argv[1], "combined") != 0 &&
                      strcmp(argv[1], "extracted") != 0)) {
        fprintf(stderr, "usage: %s combined|extracted\n", argv[0]);
        return 1;
    }
    extracted = (argv[1][0] == 'e');

    for (i = 0; i < STREAM_BYTES; i++) {   /* RANDU, top byte: ~50/50 */
        x = (65539u * x) & 0x7FFFFFFFu;
        A[i] = (uint8_t)(x >> 23);
    }
    sm_state = 0x0123456789abcdefull;      /* fixed seed: reproducible */
    for (i = 0; i < STREAM_BYTES; i++) B[i] = splitmix_byte();
    for (i = 0; i < STREAM_BYTES; i++) C[i] = splitmix_byte();
    for (i = 0; i < STREAM_BYTES; i++) D[i] = splitmix_byte();
    for (i = 0; i < STREAM_BYTES; i++) E[i] = splitmix_byte();

    for (i = 0; i < 8u * STREAM_BYTES; i++) {
        setbit(comb, 5 * i + 0, getbit(B, i));
        setbit(comb, 5 * i + 1, getbit(C, i));
        setbit(comb, 5 * i + 2, getbit(A, i));
        setbit(comb, 5 * i + 3, getbit(D, i));
        setbit(comb, 5 * i + 4, getbit(E, i));
    }

    if (!extracted) {
        fwrite(comb, 1, sizeof(comb), stdout);
    } else {
        /* The analyst's move: stride 5, phase 2 - recovers A exactly. */
        static uint8_t out[STREAM_BYTES];
        for (i = 0; i < 8u * STREAM_BYTES; i++)
            setbit(out, i, getbit(comb, 5 * i + 2));
        fwrite(out, 1, sizeof(out), stdout);
    }
    return 0;
}
