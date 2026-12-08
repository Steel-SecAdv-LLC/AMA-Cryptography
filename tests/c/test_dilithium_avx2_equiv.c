/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * The AVX2 ML-DSA transforms and pointwise product against the scalar loops
 * of src/c/ama_dilithium.c, bit for bit, over the whole of their input.
 *
 * tests/c/test_dilithium_ntt_equiv.c holds the two transforms to the scalar
 * ones on 256 polynomials of reduced coefficients and the library's own zeta
 * table.  That is the input the library gives them.  It is not what decides
 * whether a kernel is the scalar statement: a lane that takes its neighbour's
 * zeta, a shuffle that swaps two coefficients a later layer swaps back, and a
 * product that is right only while its operand fits 24 bits all need inputs
 * the library does not produce.  So this file gives the kernels
 *
 *   transforms   a zeta table of its own for each of 2,048 trials (the
 *                kernels take the table as an argument), with coefficients
 *                over all of int32 and then within (-q, q); runs of -2^31
 *                and 2^31 - 1 of every length from 1 to 128; and each of the
 *                256 unit polynomials, which puts one coefficient through
 *                every layer alone;
 *   pointwise    operands over all of int32 and within 9q (two outputs of
 *                the forward transform); every pair of nine edge values at
 *                each of the eight lane positions; and calls that write
 *                over either operand.
 *
 * The zeta table is the last 1,024 bytes of a heap block, so a table read
 * that runs past zetas[255] is a heap overflow where the sanitizer lanes
 * can see it (the kernels read the table eight entries at a time for
 * blocks that use two or four).
 *
 * The rows are PINs (AGENTS.md sections 6.3 and 6.4).  Of the 48 mutations
 * of the kernels in CHANGELOG, 2026-12-06, 47 fail this file,
 * tests/c/test_dilithium_ntt_equiv.c and the FIPS 204 KATs alike, so those
 * are held three times over; one, a product that reads an operand after it
 * has written the result over it, fails the last row here and nothing else.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ama_cryptography.h"
#include "ama_cpuid.h"

#define N 256
#define Q 8380417

#if defined(AMA_HAVE_AVX2_IMPL) && (defined(__x86_64__) || defined(_M_X64))

extern void ama_dilithium_ntt_avx2(int32_t poly[N], const int32_t zetas[256]);
extern void ama_dilithium_invntt_avx2(int32_t poly[N], const int32_t zetas[256]);
extern void ama_dilithium_poly_pointwise_avx2(int32_t r[N], const int32_t a[N],
                                              const int32_t b[N]);

static int failures = 0;

#define CHECK(cond, ...)                         \
    do {                                         \
        if (!(cond)) {                           \
            printf("FAIL: " __VA_ARGS__);        \
            printf("\n");                        \
            failures++;                          \
        } else {                                 \
            printf("PASS: " __VA_ARGS__);        \
            printf("\n");                        \
        }                                        \
    } while (0)

static uint64_t prng_state = 0x4D4C2D4453412032ULL;
static uint64_t prng(void) {
    uint64_t x = prng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    prng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

/* A value in (-q, q). */
static int32_t prng_reduced(void) {
    return (int32_t)(prng() % (2 * (uint64_t)Q - 1)) - (Q - 1);
}

/* r mod q, in [0, q). */
static int32_t mod_q(int64_t r) {
    r %= Q;
    return (int32_t)(r < 0 ? r + Q : r);
}

/* dil_montgomery_reduce of src/c/ama_dilithium.c: a * 2^-32 mod q. */
static int32_t montred(int64_t a) {
    const int32_t t = (int32_t)((uint32_t)(uint64_t)a * 58728449u);
    return (int32_t)((a - (int64_t)t * Q) >> 32);
}

static int32_t wrap_add(int32_t a, int32_t b) {
    return (int32_t)((uint32_t)a + (uint32_t)b);
}

static int32_t wrap_sub(int32_t a, int32_t b) {
    return (int32_t)((uint32_t)a - (uint32_t)b);
}

/* dil_ntt_scalar and dil_invntt_scalar of src/c/ama_dilithium.c, statement
 * for statement, with the additions and subtractions wrapping: the library's
 * coefficients never overflow them, and this file's do. */
static void ntt_ref(int32_t a[N], const int32_t *zetas) {
    unsigned len, start, j, k = 0;
    for (len = 128; len > 0; len >>= 1) {
        for (start = 0; start < N; start = j + len) {
            const int32_t zeta = zetas[++k];
            for (j = start; j < start + len; ++j) {
                const int32_t t = montred((int64_t)zeta * a[j + len]);
                a[j + len] = wrap_sub(a[j], t);
                a[j] = wrap_add(a[j], t);
            }
        }
    }
}

static void invntt_ref(int32_t a[N], const int32_t *zetas) {
    unsigned len, start, j, k = 256;
    for (len = 1; len < N; len <<= 1) {
        for (start = 0; start < N; start = j + len) {
            const int32_t zeta = -zetas[--k];
            for (j = start; j < start + len; ++j) {
                const int32_t t = a[j];
                a[j] = wrap_add(t, a[j + len]);
                a[j + len] = montred((int64_t)zeta * wrap_sub(t, a[j + len]));
            }
        }
    }
    for (j = 0; j < N; ++j) {
        a[j] = montred((int64_t)41978 * a[j]);
    }
}

/* Coefficients of `in` on which either transform differs from its loop. */
static long transform_diff(const int32_t in[N], const int32_t *zetas) {
    static int32_t want[N], got[N];
    long bad = 0;
    int i;

    memcpy(want, in, sizeof(want));
    memcpy(got, in, sizeof(got));
    ntt_ref(want, zetas);
    ama_dilithium_ntt_avx2(got, zetas);
    for (i = 0; i < N; i++) {
        bad += want[i] != got[i];
    }
    memcpy(want, in, sizeof(want));
    memcpy(got, in, sizeof(got));
    invntt_ref(want, zetas);
    ama_dilithium_invntt_avx2(got, zetas);
    for (i = 0; i < N; i++) {
        bad += want[i] != got[i];
    }
    return bad;
}

static void check_transforms(int32_t *zetas) {
    static int32_t in[N];
    long bad_random = 0, bad_reduced = 0, bad_extreme = 0, bad_unit = 0;
    int trial, run, phase, i;

    for (trial = 0; trial < 2048; trial++) {
        /* The kernels are given their zetas, and equal the scalar loops for
         * any zeta but -2^31, which the inverse transform negates. */
        for (i = 0; i < N; i++) {
            zetas[i] = prng_reduced();
        }
        for (i = 0; i < N; i++) {
            in[i] = (int32_t)(uint32_t)prng();
        }
        bad_random += transform_diff(in, zetas);
        /* And on what the library passes: |a| < q. */
        for (i = 0; i < N; i++) {
            in[i] = prng_reduced();
        }
        bad_reduced += transform_diff(in, zetas);
    }

    /* The two extremes in runs of 1, 2, 4, ... 128, starting with either. */
    for (run = 1; run <= 128; run <<= 1) {
        for (phase = 0; phase < 2; phase++) {
            for (i = 0; i < N; i++) {
                in[i] = (((i / run) + phase) & 1) ? INT32_MAX : INT32_MIN;
            }
            bad_extreme += transform_diff(in, zetas);
        }
    }

    /* One coefficient alone, at each of the 256 places. */
    for (i = 0; i < N; i++) {
        memset(in, 0, sizeof(in));
        in[i] = (int32_t)(uint32_t)prng() | 1;
        bad_unit += transform_diff(in, zetas);
    }

    CHECK(bad_random == 0,
          "transforms: %ld of %d coefficients differ from the scalar loops (coefficients "
          "over all of int32, 2048 zeta tables)",
          bad_random, 2 * 2048 * N);
    CHECK(bad_reduced == 0,
          "transforms: %ld of %d coefficients differ from the scalar loops (|a| < q)",
          bad_reduced, 2 * 2048 * N);
    CHECK(bad_extreme == 0,
          "transforms: %ld of %d coefficients differ on runs of -2^31 and 2^31 - 1",
          bad_extreme, 2 * 16 * N);
    CHECK(bad_unit == 0,
          "transforms: %ld of %d coefficients differ on the 256 one-coefficient polynomials",
          bad_unit, 2 * N * N);
}

static void check_pointwise(void) {
    static const int32_t edge[] = {INT32_MIN, INT32_MAX, 0, 1, -1, Q, -Q, Q - 1, INT32_MIN + 1};
    const int n_edge = (int)(sizeof(edge) / sizeof(edge[0]));
    static int32_t a[N], b[N], r[N], keep[N];
    long bad_random = 0, bad_mod = 0, bad_edge = 0, bad_alias = 0, edges = 0;
    int trial, i, x, y;

    for (trial = 0; trial < 2048; trial++) {
        for (i = 0; i < N; i++) {
            a[i] = (int32_t)(uint32_t)prng();
            b[i] = (int32_t)(uint32_t)prng();
        }
        ama_dilithium_poly_pointwise_avx2(r, a, b);
        for (i = 0; i < N; i++) {
            bad_random += r[i] != montred((int64_t)a[i] * b[i]);
        }

        /* What the library passes: two outputs of the forward transform.
         * r * 2^32 is then a * b mod q. */
        for (i = 0; i < N; i++) {
            a[i] = (int32_t)(prng() % (18 * (uint64_t)Q - 1)) - (9 * Q - 1);
            b[i] = (int32_t)(prng() % (18 * (uint64_t)Q - 1)) - (9 * Q - 1);
        }
        ama_dilithium_poly_pointwise_avx2(r, a, b);
        for (i = 0; i < N; i++) {
            bad_random += r[i] != montred((int64_t)a[i] * b[i]);
            bad_mod += mod_q((int64_t)r[i] * 4294967296LL) != mod_q((int64_t)a[i] * b[i]);
        }

        if (trial < 64) {
            memcpy(keep, a, sizeof(keep));
            ama_dilithium_poly_pointwise_avx2(keep, keep, b);
            bad_alias += memcmp(keep, r, sizeof(keep)) != 0;
            memcpy(keep, b, sizeof(keep));
            ama_dilithium_poly_pointwise_avx2(keep, a, keep);
            bad_alias += memcmp(keep, r, sizeof(keep)) != 0;
        }
    }

    /* Every pair of the edge values, each at each of the eight lane
     * positions.  -2^31 * -2^31 is among them: the product is 2^62, which a
     * signed 64-bit lane holds. */
    for (x = 0; x < n_edge; x++) {
        for (y = 0; y < n_edge; y++) {
            for (i = 0; i < N; i++) {
                a[i] = prng_reduced();
                b[i] = prng_reduced();
            }
            for (i = 0; i < 8; i++) {
                a[17 * 8 + 9 * i] = edge[x];
                b[17 * 8 + 9 * i] = edge[y];
            }
            ama_dilithium_poly_pointwise_avx2(r, a, b);
            for (i = 0; i < N; i++) {
                bad_edge += r[i] != montred((int64_t)a[i] * b[i]);
            }
            edges++;
        }
    }

    CHECK(bad_random == 0,
          "pointwise product: %ld of %d coefficients differ from the scalar formula (operands "
          "over all of int32, and within 9q)",
          bad_random, 2 * 2048 * N);
    CHECK(bad_mod == 0, "pointwise product: %ld of %d results times 2^32 are not a * b mod q",
          bad_mod, 2048 * N);
    CHECK(bad_edge == 0 && edges == (long)n_edge * n_edge,
          "pointwise product: %ld coefficients differ on %ld pairs of extremes", bad_edge,
          edges);
    CHECK(bad_alias == 0,
          "pointwise product: %ld of 128 calls that write over an operand differ", bad_alias);
}

int main(void) {
    int32_t *block, *zetas;

    printf("===========================================\n");
    printf("ML-DSA AVX2 kernels against the scalar loops\n");
    printf("===========================================\n");

    if (!ama_has_avx2()) {
        printf("SKIP: the kernels are compiled in and this CPU has no AVX2\n");
        return 77;
    }

    /* The table ends where its block ends. */
    block = malloc(N * sizeof(*block));
    if (block == NULL) {
        printf("FAIL: no memory for a zeta table\n");
        return 1;
    }
    zetas = block;

    check_transforms(zetas);
    check_pointwise();

    free(block);
    printf("\n%s: %d failure(s)\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}

#else /* no AVX2 kernels in this build */

int main(void) {
    printf("SKIP: this build has no ML-DSA AVX2 kernels (not x86-64, or "
           "AMA_ENABLE_AVX2=OFF)\n");
    return 77;
}

#endif
