/*
 * udtest.c - mrng-udtest: upper-dimensional structural analysis of an
 *            entropy stream.
 *
 * DOCTRINE: statistical tests cannot certify randomness, only falsify a
 * generator. This battery targets the dimensions where real backdoors and
 * real defects live - the JOINT distribution across samples - because a
 * compromised source can be flat in every marginal while being
 * catastrophically structured in higher dimensions (Dual_EC lived in the
 * relationship between successive outputs; LCG tuples fall on Marsaglia's
 * hyperplanes; the Mersenne Twister is fully linear over GF(2)).
 *
 * Battery (run BEFORE marginal suites like ent/dieharder - structure
 * first, marginals second):
 *
 *   1. Serial d-dimensional equidistribution: chi-square over
 *      non-overlapping d-tuples of k-bit symbols, embeddings up to d=16.
 *   2. Marsaglia birthday spacings (64 trials, m=4096, n=2^32).
 *   3. Binary matrix rank over GF(2), 32x32.
 *   4. CORRELATION DIMENSION (Grassberger-Procaccia, Chebyshev norm):
 *      embed non-overlapping tuples of 16-bit words as points in
 *      d-dimensional space, d in {2,3,4,6,8}, and estimate the fractal
 *      density exponent D from the pair-correlation integral C(r).
 *      Under the max-norm the per-axis hit probability for uniform
 *      i.i.d. coordinates is exactly q(r) = 2r - r^2, so
 *      E[C(r)] = q(r)^d and the slope estimator
 *          D = ln(C(r2)/C(r1)) / ln(q(r2)/q(r1))
 *      has expectation exactly d, edge effects included in the
 *      prediction rather than excused. A true RNG fills the embedding
 *      space: D ~= d. A structured generator collapses onto a
 *      lower-dimensional attractor: D < d. RANDU in 3-space shows its
 *      fifteen planes as D ~= 2.x.
 *   5. Serial correlation across dimensional strides (lags 1..8 over
 *      16-bit words).
 *
 * FALSIFIERS FOR THE BATTERY ITSELF: --gen randu and --gen counter are
 * built-in adversarial controls. The battery must FAIL them, or the
 * battery is broken. `make validate` runs the controls first.
 *
 * Usage:
 *   mrng-udtest [-f FILE] [-n BYTES] [--gen randu|counter]
 *   ./mrng -r -n 8388608 | mrng-udtest
 *
 * Exit: 0 = no structure detected, 1 = structure detected (FAIL),
 *       2 = usage or insufficient data.
 *
 * SPDX-License-Identifier: MIT
 */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEFAULT_BYTES (8u * 1024u * 1024u)
#define MIN_BYTES     (2u * 1024u * 1024u)

#define P_FAIL 1e-6
#define P_WARN 1e-4

static int g_fail = 0, g_warn = 0;

static void verdict(const char *name, double p, const char *detail)
{
    const char *v = "pass";
    if (p < P_FAIL) { v = "FAIL"; g_fail++; }
    else if (p < P_WARN) { v = "WARN"; g_warn++; }
    printf("  %-44s p=%-12.4g %-4s %s\n", name, p, v, detail ? detail : "");
}

/* ------------------------------------------------------------------ */
/* p-value plumbing                                                   */
/* ------------------------------------------------------------------ */

/* Upper regularized incomplete gamma Q(a,x), NR-style series/CF. */
static double gammq(double a, double x)
{
    if (x < 0 || a <= 0) return 1.0;
    if (x == 0) return 1.0;
    if (x < a + 1.0) {
        /* series for P(a,x), return 1-P */
        double ap = a, sum = 1.0 / a, del = sum;
        int i;
        for (i = 0; i < 500; i++) {
            ap += 1.0;
            del *= x / ap;
            sum += del;
            if (fabs(del) < fabs(sum) * 1e-14)
                break;
        }
        return 1.0 - sum * exp(-x + a * log(x) - lgamma(a));
    } else {
        /* continued fraction for Q(a,x) */
        double b = x + 1.0 - a, c = 1e300, d = 1.0 / b, h = d;
        int i;
        for (i = 1; i < 500; i++) {
            double an = -i * (i - a);
            b += 2.0;
            d = an * d + b; if (fabs(d) < 1e-300) d = 1e-300;
            c = b + an / c; if (fabs(c) < 1e-300) c = 1e-300;
            d = 1.0 / d;
            {
                double del = d * c;
                h *= del;
                if (fabs(del - 1.0) < 1e-14)
                    break;
            }
        }
        return exp(-x + a * log(x) - lgamma(a)) * h;
    }
}

/* chi-square upper-tail p; Wilson-Hilferty for large df. */
static double chisq_p(double df, double x)
{
    if (df > 200.0) {
        double t = pow(x / df, 1.0 / 3.0);
        double mu = 1.0 - 2.0 / (9.0 * df);
        double sd = sqrt(2.0 / (9.0 * df));
        double z = (t - mu) / sd;
        return 0.5 * erfc(z / sqrt(2.0));
    }
    return gammq(df / 2.0, x / 2.0);
}

static double ztest_2sided(double z)
{
    return erfc(fabs(z) / sqrt(2.0));
}

/* ------------------------------------------------------------------ */
/* Built-in adversarial controls                                      */
/* ------------------------------------------------------------------ */

/* RANDU: x' = 65539 x mod 2^31. The canonical hyperplane generator -
 * consecutive triples fall on 15 planes in 3-space. Output: top 16 bits
 * as little-endian words. */
static void gen_randu(uint8_t *buf, size_t len)
{
    uint32_t x = 1;
    size_t i;
    for (i = 0; i + 1 < len; i += 2) {
        uint16_t w;
        x = (uint32_t)(((uint64_t)x * 65539u) & 0x7fffffffu);
        w = (uint16_t)(x >> 15);
        buf[i] = (uint8_t)w;
        buf[i + 1] = (uint8_t)(w >> 8);
    }
}

/* Counter ramp: the pathological control - fails everything. */
static void gen_counter(uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++)
        buf[i] = (uint8_t)(i);
}

/* ------------------------------------------------------------------ */
/* 1. Serial d-dimensional equidistribution                           */
/* ------------------------------------------------------------------ */

static uint32_t get_symbol(const uint8_t *b, size_t bit_off, int k)
{
    /* read k bits starting at bit_off (k <= 16) */
    size_t byte = bit_off >> 3;
    int shift = (int)(bit_off & 7);
    uint32_t v = ((uint32_t)b[byte]) |
                 ((uint32_t)b[byte + 1] << 8) |
                 ((uint32_t)b[byte + 2] << 16);
    return (v >> shift) & ((1u << k) - 1u);
}

static void serial_test(const uint8_t *data, size_t len, int k, int d)
{
    size_t cells = (size_t)1 << (k * d);
    size_t bits = (len - 4) * 8; /* margin for get_symbol read-ahead */
    size_t tuple_bits = (size_t)k * d;
    size_t ntuples = bits / tuple_bits;
    uint32_t *count;
    double chi2 = 0.0, expect;
    size_t i;
    char name[64], detail[64];

    count = calloc(cells, sizeof(uint32_t));
    if (!count)
        return;

    for (i = 0; i < ntuples; i++) {
        size_t off = i * tuple_bits;
        uint32_t idx = 0;
        int j;
        for (j = 0; j < d; j++)
            idx = (idx << k) | get_symbol(data, off + (size_t)j * k, k);
        count[idx]++;
    }

    expect = (double)ntuples / (double)cells;
    for (i = 0; i < cells; i++) {
        double diff = (double)count[i] - expect;
        chi2 += diff * diff / expect;
    }
    free(count);

    snprintf(name, sizeof(name), "serial equidistribution k=%d bits, d=%d", k, d);
    snprintf(detail, sizeof(detail), "(chi2=%.0f df=%zu)", chi2, cells - 1);
    verdict(name, chisq_p((double)(cells - 1), chi2), detail);
}

/* Lagged byte pairs (b_i, b_{i+lag}) over disjoint index pairs: probes
 * the joint distribution at dimensional strides. Adjacent-window serial
 * tests over the same bit span are bijections of one histogram and thus
 * redundant with each other; varying the lag is what makes each test
 * carry new information. */
static void lagged_pair_test(const uint8_t *data, size_t len, int lag)
{
    enum { CELLS = 65536 };
    uint32_t *count = calloc(CELLS, sizeof(uint32_t));
    size_t step = (size_t)lag + 1, i, ntuples = 0;
    double chi2 = 0.0, expect;
    char name[64], detail[64];

    if (!count)
        return;
    for (i = 0; i + lag < len; i += step) {
        count[((uint32_t)data[i] << 8) | data[i + lag]]++;
        ntuples++;
    }
    expect = (double)ntuples / (double)CELLS;
    for (i = 0; i < CELLS; i++) {
        double diff = (double)count[i] - expect;
        chi2 += diff * diff / expect;
    }
    free(count);
    snprintf(name, sizeof(name), "lagged pair equidistribution, lag=%d", lag);
    snprintf(detail, sizeof(detail), "(chi2=%.0f df=%u)", chi2, CELLS - 1);
    verdict(name, chisq_p((double)(CELLS - 1), chi2), detail);
}

/* ------------------------------------------------------------------ */
/* 2. Marsaglia birthday spacings                                     */
/* ------------------------------------------------------------------ */

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

static void birthday_test(const uint8_t *data, size_t len)
{
    enum { M = 4096, TRIALS = 64 };
    size_t need = (size_t)M * 4 * TRIALS;
    uint32_t bd[M], sp[M];
    double lambda = 4.0; /* m^3 / (4 * 2^32) */
    double total_expect = lambda * TRIALS;
    long dup_total = 0;
    int t;
    char detail[64];

    if (len < need) {
        printf("  %-44s skipped (need %zu bytes)\n",
               "birthday spacings", need);
        return;
    }

    for (t = 0; t < TRIALS; t++) {
        const uint8_t *p = data + (size_t)t * M * 4;
        int i;
        for (i = 0; i < M; i++)
            bd[i] = (uint32_t)p[i * 4] | ((uint32_t)p[i * 4 + 1] << 8) |
                    ((uint32_t)p[i * 4 + 2] << 16) |
                    ((uint32_t)p[i * 4 + 3] << 24);
        qsort(bd, M, sizeof(uint32_t), cmp_u32);
        for (i = 0; i < M - 1; i++)
            sp[i] = bd[i + 1] - bd[i];
        qsort(sp, M - 1, sizeof(uint32_t), cmp_u32);
        for (i = 1; i < M - 1; i++)
            if (sp[i] == sp[i - 1])
                dup_total++;
    }

    {
        double z = ((double)dup_total - total_expect) / sqrt(total_expect);
        snprintf(detail, sizeof(detail), "(dups=%ld expect=%.0f)",
                 dup_total, total_expect);
        verdict("birthday spacings (64 trials, Poisson)", ztest_2sided(z),
                detail);
    }
}

/* ------------------------------------------------------------------ */
/* 3. Binary matrix rank 32x32 over GF(2)                             */
/* ------------------------------------------------------------------ */

static int rank32(uint32_t rows[32])
{
    int rank = 0, col, r;
    for (col = 31; col >= 0 && rank < 32; col--) {
        uint32_t mask = 1u << col;
        int pivot = -1;
        for (r = rank; r < 32; r++)
            if (rows[r] & mask) { pivot = r; break; }
        if (pivot < 0)
            continue;
        { uint32_t tmp = rows[rank]; rows[rank] = rows[pivot]; rows[pivot] = tmp; }
        for (r = 0; r < 32; r++)
            if (r != rank && (rows[r] & mask))
                rows[r] ^= rows[rank];
        rank++;
    }
    return rank;
}

static void rank_test(const uint8_t *data, size_t len)
{
    /* Asymptotic full/deficient rank probabilities for random GF(2) 32x32 */
    static const double pfull = 0.2887880951, pm1 = 0.5775761902,
                        pm2 = 0.1283502644;
    double prest = 1.0 - pfull - pm1 - pm2;
    size_t nmat = len / 128;
    long c[4] = {0, 0, 0, 0};
    size_t m;
    double chi2 = 0.0;
    char detail[64];

    if (nmat > 8000)
        nmat = 8000;
    if (nmat < 200) {
        printf("  %-44s skipped (insufficient data)\n", "matrix rank 32x32");
        return;
    }

    for (m = 0; m < nmat; m++) {
        uint32_t rows[32];
        int i, rk;
        const uint8_t *p = data + m * 128;
        for (i = 0; i < 32; i++)
            rows[i] = (uint32_t)p[i * 4] | ((uint32_t)p[i * 4 + 1] << 8) |
                      ((uint32_t)p[i * 4 + 2] << 16) |
                      ((uint32_t)p[i * 4 + 3] << 24);
        rk = rank32(rows);
        if (rk == 32) c[0]++;
        else if (rk == 31) c[1]++;
        else if (rk == 30) c[2]++;
        else c[3]++;
    }

    {
        double e[4] = { pfull * nmat, pm1 * nmat, pm2 * nmat, prest * nmat };
        int i;
        for (i = 0; i < 4; i++) {
            double diff = (double)c[i] - e[i];
            chi2 += diff * diff / e[i];
        }
    }
    snprintf(detail, sizeof(detail), "(%zu matrices, chi2=%.1f)", nmat, chi2);
    verdict("matrix rank 32x32 over GF(2)", chisq_p(3.0, chi2), detail);
}

/* ------------------------------------------------------------------ */
/* 4. Correlation dimension (fractal density)                         */
/* ------------------------------------------------------------------ */

static void corrdim_test(const uint8_t *data, size_t len, int d,
                         double t1, double t2, const char *band)
{
    enum { NPTS = 3000 };
    static double pts[NPTS][8];
    size_t need = (size_t)NPTS * d * 2;
    double q1, q2, r1, r2;
    long c1 = 0, c2 = 0;
    long npairs = (long)NPTS * (NPTS - 1) / 2;
    int i, j;
    char name[64], detail[96];

    if (len < need)
        return;

    /* Points: non-overlapping d-tuples of consecutive 16-bit LE words. */
    for (i = 0; i < NPTS; i++) {
        const uint8_t *p = data + (size_t)i * d * 2;
        for (j = 0; j < d; j++) {
            uint16_t w = (uint16_t)p[j * 2] | ((uint16_t)p[j * 2 + 1] << 8);
            pts[i][j] = (double)w / 65536.0;
        }
    }

    /* Radii from target correlation-integral levels t1 < t2 per band.
     * Per-axis hit prob under max-norm for uniform: q(r) = 2r - r^2,
     * so r = 1 - sqrt(1 - q). Multi-scale bands matter: structure with a
     * characteristic length (e.g. RANDU's inter-plane spacing 1/sqrt(118))
     * is invisible at radii coarser than that length and glaring below
     * it. Fractal density must be probed across scales, not at one. */
    q1 = pow(t1, 1.0 / d);
    q2 = pow(t2, 1.0 / d);
    r1 = 1.0 - sqrt(1.0 - q1);
    r2 = 1.0 - sqrt(1.0 - q2);

    for (i = 0; i < NPTS; i++) {
        for (j = i + 1; j < NPTS; j++) {
            double m = 0.0;
            int a;
            for (a = 0; a < d; a++) {
                double diff = fabs(pts[i][a] - pts[j][a]);
                if (diff > m)
                    m = diff;
                if (m >= r2)
                    break;
            }
            if (m < r2) {
                c2++;
                if (m < r1)
                    c1++;
            }
        }
    }

    {
        double C1 = (double)c1 / (double)npairs;
        double C2 = (double)c2 / (double)npairs;
        double D, dev, p;

        if (c1 < 50) {
            snprintf(name, sizeof(name),
                     "correlation dim d=%d %s", d, band);
            printf("  %-44s skipped (thin pair counts)\n", name);
            return;
        }
        /* Slope estimator: expectation is exactly d for uniform i.i.d. */
        D = log(C2 / C1) / log(q2 / q1);
        dev = fabs(D - (double)d) / (double)d;
        /* Tolerance-based: >10% collapse of fractal density = structure.
         * Map to pseudo-p for uniform reporting: pass=1, warn/fail bands. */
        p = (dev > 0.10) ? 1e-9 : (dev > 0.05 ? 5e-5 : 1.0);
        snprintf(name, sizeof(name),
                 "correlation dimension d=%d, %s scale", d, band);
        snprintf(detail, sizeof(detail),
                 "(D=%.3f expect %.0f, dev %.1f%%)", D, (double)d, dev * 100);
        verdict(name, p, detail);
    }
}

/* ------------------------------------------------------------------ */
/* 5. Serial correlation across dimensional strides                   */
/* ------------------------------------------------------------------ */

static void serialcorr_test(const uint8_t *data, size_t len)
{
    size_t nwords = len / 2;
    double *w;
    double mean = 0.0, var = 0.0;
    size_t i;
    int lag;

    if (nwords > 1000000)
        nwords = 1000000;
    w = malloc(nwords * sizeof(double));
    if (!w)
        return;
    for (i = 0; i < nwords; i++)
        w[i] = (double)((uint16_t)data[i * 2] |
                        ((uint16_t)data[i * 2 + 1] << 8));
    for (i = 0; i < nwords; i++)
        mean += w[i];
    mean /= (double)nwords;
    for (i = 0; i < nwords; i++)
        var += (w[i] - mean) * (w[i] - mean);
    var /= (double)nwords;
    if (var <= 0.0) {
        verdict("serial correlation (degenerate variance)", 0.0, "");
        free(w);
        return;
    }

    for (lag = 1; lag <= 8; lag++) {
        double cov = 0.0, r, z;
        size_t n = nwords - (size_t)lag;
        char name[64], detail[48];
        for (i = 0; i < n; i++)
            cov += (w[i] - mean) * (w[i + lag] - mean);
        cov /= (double)n;
        r = cov / var;
        z = r * sqrt((double)n);
        snprintf(name, sizeof(name), "serial correlation, stride %d", lag);
        snprintf(detail, sizeof(detail), "(r=%+.5f)", r);
        verdict(name, ztest_2sided(z), detail);
    }
    free(w);
}

/* ------------------------------------------------------------------ */
/* Driver                                                             */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    const char *file = NULL, *gen = NULL;
    size_t nbytes = DEFAULT_BYTES;
    uint8_t *data;
    size_t got = 0;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-f") == 0 && i + 1 < argc)
            file = argv[++i];
        else if (strcmp(argv[i], "-n") == 0 && i + 1 < argc)
            nbytes = (size_t)strtoull(argv[++i], NULL, 0);
        else if (strcmp(argv[i], "--gen") == 0 && i + 1 < argc)
            gen = argv[++i];
        else {
            fprintf(stderr,
                "usage: %s [-f FILE] [-n BYTES] [--gen randu|counter]\n",
                argv[0]);
            return 2;
        }
    }

    if (nbytes < MIN_BYTES) {
        fprintf(stderr, "mrng-udtest: need at least %u bytes\n", MIN_BYTES);
        return 2;
    }

    data = malloc(nbytes + 16);
    if (!data)
        return 2;
    memset(data, 0, nbytes + 16);

    if (gen && strcmp(gen, "randu") == 0) {
        gen_randu(data, nbytes);
        got = nbytes;
        printf("stream: RANDU control (the battery MUST fail this)\n");
    } else if (gen && strcmp(gen, "counter") == 0) {
        gen_counter(data, nbytes);
        got = nbytes;
        printf("stream: counter control (the battery MUST fail this)\n");
    } else if (gen) {
        fprintf(stderr, "mrng-udtest: unknown --gen '%s'\n", gen);
        free(data);
        return 2;
    } else {
        FILE *f = file ? fopen(file, "rb") : stdin;
        if (!f) {
            fprintf(stderr, "mrng-udtest: cannot open %s\n", file);
            free(data);
            return 2;
        }
        got = fread(data, 1, nbytes, f);
        if (file)
            fclose(f);
        if (got < MIN_BYTES) {
            fprintf(stderr, "mrng-udtest: got %zu bytes, need >= %u\n",
                    got, MIN_BYTES);
            free(data);
            return 2;
        }
        printf("stream: %s (%zu bytes)\n", file ? file : "stdin", got);
    }

    printf("upper-dimensional structural analysis "
           "(structure-first; run before marginal suites)\n");

    serial_test(data, got, 8, 1);
    serial_test(data, got, 8, 2);
    serial_test(data, got, 4, 3);
    lagged_pair_test(data, got, 2);
    lagged_pair_test(data, got, 3);
    lagged_pair_test(data, got, 5);
    lagged_pair_test(data, got, 8);
    birthday_test(data, got);
    rank_test(data, got);
    { /* two scale bands per embedding: coarse and fine */
        static const int dims[] = { 2, 3, 4, 6, 8 };
        size_t di;
        for (di = 0; di < sizeof(dims) / sizeof(dims[0]); di++) {
            corrdim_test(data, got, dims[di], 0.020, 0.150, "coarse");
            corrdim_test(data, got, dims[di], 0.0008, 0.006, "fine");
        }
    }
    serialcorr_test(data, got);

    printf("verdict: %s (%d fail, %d warn)\n",
           g_fail ? "STRUCTURE DETECTED - falsified"
                  : "no structure detected (not a certification)",
           g_fail, g_warn);

    free(data);
    return g_fail ? 1 : 0;
}
