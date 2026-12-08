/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * ML-DSA's whole-polynomial loops as NEON kernels compute what the scalar
 * loops of src/c/ama_dilithium.c compute, and the dispatcher installs every
 * one of them.
 *
 * WHY THIS FILE EXISTS
 *
 * On AArch64 the portable source is compiled without the SIMD register file
 * (-mgeneral-regs-only, CMakeLists.txt), so no loop of ama_dilithium.c can
 * be vector code, and ML-DSA-65 signing ran 8.6% more instructions there
 * until eight of them were written out in src/c/neon/ama_dilithium_neon.c:
 * add, subtract, the reduction to a small representative, the conditional
 * add of q, the infinity-norm check, Power2Round, Decompose and UseHint.
 *
 * The norm check is the one a signature's validity rests on directly.  A
 * check that misses a coefficient in one lane releases a signature whose z
 * is out of range, which every other implementation rejects and which is
 * the bound that keeps z from leaking s1; a check that fires early rejects
 * attempts the standard accepts and signs a different (still valid)
 * signature than the vectors hold.  The first is not something a
 * known-answer vector finds: its signatures are the accepted ones.
 *
 * WHAT IT CHECKS
 *
 *   wiring       each of the eight slots of the dispatch table holds its
 *                NEON kernel
 *   reduction    every a in [-2q, 2q], a strided walk of the whole domain
 *                [-2^31, 2^31 - 2^22 - 1] and its ends: the scalar formula,
 *                a residue of a, inside [-6283009, 6283008]
 *   add,         wrapping 32-bit sums of random and extreme operands, and
 *   subtract     the result written over either operand
 *   norm check   for each bound the three parameter sets use, and the
 *                smallest and largest a caller may pass: one coefficient
 *                at B-1, B, -(B-1), -B, B+1 and q-1, at each of the 256
 *                positions, in a polynomial of zeros and in one just
 *                inside the bound; and random polynomials, against
 *                max |a_i| >= B
 *   rounding     Power2Round, Decompose, UseHint and the conditional add of
 *                q on random coefficients of [-2q, 2q] against FIPS 204
 *                Algorithms 35, 36 and 40 evaluated with the remainder
 *                operator, and with the result written over the input
 *
 *   pointwise    the Montgomery product of two polynomials on operands
 *   product      over the whole of int32 and on every arrangement of
 *                -2^31, 2^31 - 1, 0, 1, -1 and q against each other but
 *                one, against the scalar formula; on operands the forward
 *                transform can leave (|a| < 9q), against the product mod q
 *                as well; and with the result written over either operand.
 *                The one arrangement left out is -2^31 times -2^31, where
 *                the kernel's doubling high half saturates and it returns
 *                one less than the scalar formula
 *                (src/c/neon/ama_dilithium_neon.c says why no caller forms
 *                it).  Until 2026-12-05 no test called this kernel but the
 *                known-answer vectors
 *   transforms   the forward and the inverse NTT on coefficients over the
 *                whole of int32, with a zeta table of this file's own in
 *                place of FIPS 204's, and on polynomials of -2^31 and
 *                2^31 - 1 in runs of every length a layer pairs, against
 *                the scalar loops written out here in wrapping arithmetic.
 *                tests/c/test_dilithium_ntt_equiv.c holds the same two
 *                kernels on FIPS 204's table and reduced inputs; the rows
 *                here are for what that cannot tell: the Montgomery product
 *                of the kernels is built from doubling high halves, which
 *                equals the scalar one for every operand only because two
 *                low words cancel, and a table of unrelated values tells
 *                two zetas apart wherever they are read from
 *
 * tests/c/test_ml_dsa_rounding.c runs the four rounding loops through the
 * library's own call path on every value of [-2q, 2q]; on a build that has
 * these kernels that path is the kernels, and that test is the exhaustive
 * one.  The rows here reach them by address, so they hold whatever the
 * dispatcher selects, and cover what that test's hook does not: a result
 * that overwrites its input.
 *
 * On a build without the kernels (any other architecture, or
 * AMA_ENABLE_NEON=OFF) there is nothing to check and the test exits 77.
 * With them, a slot that is NULL is a failure, not a skip.
 *
 * LABELS (AGENTS.md section 6.4)
 *
 * Each kernel's rows are PINs: each fails when its kernel is altered, and
 * the wiring row fails when the dispatcher leaves a slot out (the mutations
 * and the rows they fail are in CHANGELOG, 2026-12-05).
 *
 * The transform rows and the pointwise rows are PINs held redundantly
 * (section 6.3): each of the twenty-two mutations of the two transforms and
 * each of the five of the product that change a value failed these rows,
 * and failed tests/c/test_dilithium_ntt_equiv.c and the known-answer
 * vectors as well.  Two more mutations of the product changed no value and
 * no test: rounding the high half of a * b, and halving the two high halves
 * apart; both leave the result what it was, because the two halves end in
 * the same bit.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ama_cryptography.h"
#include "ama_dispatch.h"

#define N 256
#define Q 8380417
#define D 13

#if defined(AMA_HAVE_NEON_IMPL) && defined(__aarch64__)

extern void ama_dilithium_poly_add_neon(int32_t c[N], const int32_t a[N], const int32_t b[N]);
extern void ama_dilithium_poly_sub_neon(int32_t c[N], const int32_t a[N], const int32_t b[N]);
extern void ama_dilithium_poly_reduce_neon(int32_t a[N]);
extern void ama_dilithium_poly_caddq_neon(int32_t a[N]);
extern int ama_dilithium_poly_chknorm_neon(const int32_t a[N], int32_t bound);
extern void ama_dilithium_poly_power2round_neon(int32_t a1[N], int32_t a0[N],
                                                const int32_t a[N]);
extern void ama_dilithium_poly_decompose_neon(int32_t a1[N], int32_t a0[N], const int32_t a[N],
                                              int32_t gamma2);
extern void ama_dilithium_poly_use_hint_neon(int32_t w[N], const int32_t v[N],
                                             const uint8_t flags[N], int32_t gamma2);
extern void ama_dilithium_poly_pointwise_neon(int32_t r[N], const int32_t a[N],
                                              const int32_t b[N]);
extern void ama_dilithium_ntt_neon(int32_t poly[N], const int32_t zetas[256]);
extern void ama_dilithium_invntt_neon(int32_t poly[N], const int32_t zetas[256]);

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

static uint64_t prng_state = 0x4D4C2D445341204EULL;
static uint64_t prng(void) {
    uint64_t x = prng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    prng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

/* r mod q, in [0, q). */
static int32_t mod_q(int64_t r) {
    const int64_t m = r % Q;
    return (int32_t)(m < 0 ? m + Q : m);
}

/* r mod+- alpha for even alpha: the representative in (-alpha/2, alpha/2]. */
static int32_t mod_pm(int32_t r_plus, int32_t alpha) {
    const int32_t m = r_plus % alpha;
    return m > alpha / 2 ? m - alpha : m;
}

/* FIPS 204 Algorithm 35. */
static int32_t spec_power2round(int32_t r, int32_t *r0) {
    const int32_t r_plus = mod_q(r);
    *r0 = mod_pm(r_plus, 1 << D);
    return (r_plus - *r0) / (1 << D);
}

/* FIPS 204 Algorithm 36. */
static int32_t spec_decompose(int32_t r, int32_t gamma2, int32_t *r0) {
    const int32_t r_plus = mod_q(r);
    *r0 = mod_pm(r_plus, 2 * gamma2);
    if (r_plus - *r0 == Q - 1) {
        *r0 -= 1;
        return 0;
    }
    return (r_plus - *r0) / (2 * gamma2);
}

/* FIPS 204 Algorithm 40. */
static int32_t spec_use_hint(int32_t r, int h, int32_t gamma2) {
    const int32_t m = (Q - 1) / (2 * gamma2);
    int32_t r0;
    const int32_t r1 = spec_decompose(r, gamma2, &r0);
    if (h && r0 > 0) return (r1 + 1) % m;
    if (h) return (r1 + m - 1) % m;
    return r1;
}

/* The scalar reduction: for a <= 2^31 - 2^22 - 1, a residue of a near 0. */
static int32_t reduce32(int32_t a) {
    const int32_t t = (a + (1 << 22)) >> 23;
    return a - t * Q;
}

static void check_wiring(void) {
    const ama_dispatch_table_t *dt = ama_get_dispatch_table();

    CHECK(dt->dilithium_poly_add == ama_dilithium_poly_add_neon &&
              dt->dilithium_poly_sub == ama_dilithium_poly_sub_neon,
          "the dilithium_poly_add and _sub slots hold the NEON kernels");
    CHECK(dt->dilithium_poly_reduce == ama_dilithium_poly_reduce_neon &&
              dt->dilithium_poly_caddq == ama_dilithium_poly_caddq_neon,
          "the dilithium_poly_reduce and _caddq slots hold the NEON kernels");
    CHECK(dt->dilithium_poly_chknorm == ama_dilithium_poly_chknorm_neon,
          "the dilithium_poly_chknorm slot holds the NEON kernel");
    CHECK(dt->dilithium_poly_power2round == ama_dilithium_poly_power2round_neon &&
              dt->dilithium_poly_decompose == ama_dilithium_poly_decompose_neon &&
              dt->dilithium_poly_use_hint == ama_dilithium_poly_use_hint_neon,
          "the dilithium_poly_power2round, _decompose and _use_hint slots hold the NEON "
          "kernels");
}

/* One polynomial through the reduction; counts what differs from the scalar
 * formula, is not a residue of the input, or leaves the documented range. */
static void reduce_block(const int32_t in[N], unsigned valid, long *bad_formula,
                         long *bad_residue, long *bad_range) {
    static int32_t out[N];
    unsigned j;

    memcpy(out, in, sizeof(out));
    ama_dilithium_poly_reduce_neon(out);
    for (j = 0; j < valid; j++) {
        *bad_formula += (out[j] != reduce32(in[j]));
        *bad_residue += (mod_q(out[j]) != mod_q(in[j]));
        *bad_range += (out[j] < -6283009 || out[j] > 6283008);
    }
}

static void check_reduce(void) {
    static int32_t in[N];
    const int64_t top = (int64_t)INT32_MAX - (1 << 22);
    long bad_formula = 0, bad_residue = 0, bad_range = 0, walked = 0;
    int64_t start;
    unsigned j;

    for (start = -2LL * Q; start <= 2LL * Q; start += N) {
        const int64_t left = 2LL * Q - start + 1;
        for (j = 0; j < N; j++) {
            in[j] = (int32_t)((j < left) ? start + j : 2LL * Q);
        }
        reduce_block(in, (left < N) ? (unsigned)left : N, &bad_formula, &bad_residue,
                     &bad_range);
    }
    CHECK(bad_formula == 0 && bad_residue == 0 && bad_range == 0,
          "reduction: of every a in [-2q, 2q], %ld differ from the scalar formula, %ld are "
          "not a residue of a, %ld leave [-6283009, 6283008]",
          bad_formula, bad_residue, bad_range);

    /* The whole domain, 4099 apart (a prime: the walk meets every lane and
     * every residue of 2^23), with both ends in the first polynomial. */
    bad_formula = bad_residue = bad_range = 0;
    start = INT32_MIN;
    while (start <= top) {
        for (j = 0; j < N; j++) {
            in[j] = (int32_t)((start <= top) ? start : top);
            start += 4099;
            walked++;
        }
        if (walked == N) {
            in[1] = (int32_t)top;
            in[2] = (int32_t)top - 1;
            in[3] = INT32_MIN + 1;
        }
        reduce_block(in, N, &bad_formula, &bad_residue, &bad_range);
    }
    CHECK(bad_formula == 0 && bad_residue == 0 && bad_range == 0,
          "reduction: of %ld inputs across [-2^31, 2^31 - 2^22 - 1], %ld differ from the "
          "scalar formula, %ld are not a residue of a, %ld leave [-6283009, 6283008]",
          walked, bad_formula, bad_residue, bad_range);
}

static void check_add_sub(void) {
    static int32_t a[N], b[N], r[N], keep[N];
    long bad_add = 0, bad_sub = 0, bad_alias = 0;
    int it, j;

    for (it = 0; it < 4096; it++) {
        for (j = 0; j < N; j++) {
            a[j] = (int32_t)prng();
            b[j] = (int32_t)prng();
        }
        if (it < 4) {
            for (j = 0; j < N; j++) {
                a[j] = (it & 1) ? INT32_MAX : INT32_MIN;
                b[j] = (it & 2) ? INT32_MAX : INT32_MIN;
            }
        }
        ama_dilithium_poly_add_neon(r, a, b);
        for (j = 0; j < N; j++) {
            bad_add += (r[j] != (int32_t)((uint32_t)a[j] + (uint32_t)b[j]));
        }
        ama_dilithium_poly_sub_neon(r, a, b);
        for (j = 0; j < N; j++) {
            bad_sub += (r[j] != (int32_t)((uint32_t)a[j] - (uint32_t)b[j]));
        }
        if (it < 64) {
            ama_dilithium_poly_add_neon(r, a, b);
            memcpy(keep, a, sizeof(keep));
            ama_dilithium_poly_add_neon(keep, keep, b);     /* c == a */
            bad_alias += (memcmp(keep, r, sizeof(r)) != 0);
            memcpy(keep, b, sizeof(keep));
            ama_dilithium_poly_add_neon(keep, a, keep);     /* c == b */
            bad_alias += (memcmp(keep, r, sizeof(r)) != 0);
            ama_dilithium_poly_sub_neon(r, a, b);
            memcpy(keep, a, sizeof(keep));
            ama_dilithium_poly_sub_neon(keep, keep, b);
            bad_alias += (memcmp(keep, r, sizeof(r)) != 0);
            memcpy(keep, b, sizeof(keep));
            ama_dilithium_poly_sub_neon(keep, a, keep);
            bad_alias += (memcmp(keep, r, sizeof(r)) != 0);
        }
    }
    CHECK(bad_add == 0, "add: %ld of %d coefficients differ from the wrapping sum", bad_add,
          4096 * N);
    CHECK(bad_sub == 0, "subtract: %ld of %d coefficients differ from the wrapping difference",
          bad_sub, 4096 * N);
    CHECK(bad_alias == 0, "add, subtract: %ld of 256 calls that write over an operand differ",
          bad_alias);
}

/* 1 if any |a_i| >= bound: FIPS 204's infinity-norm test. */
static int norm_reaches(const int32_t a[N], int32_t bound) {
    int j, reached = 0;
    for (j = 0; j < N; j++) {
        const int32_t magnitude = a[j] < 0 ? -a[j] : a[j];
        reached |= (magnitude >= bound);
    }
    return reached;
}

static void check_chknorm(void) {
    /* gamma1 - beta, gamma2 - beta and gamma2 for ML-DSA-44, -65 and -87
     * (FIPS 204 Table 1: beta = 78, 196, 120), then the least bound and the
     * greatest the caller lets through to the scan. */
    static const int32_t BOUNDS[] = {
        (1 << 17) - 78,      (1 << 19) - 196,      (1 << 19) - 120,
        (Q - 1) / 88 - 78,   (Q - 1) / 32 - 196,   (Q - 1) / 32 - 120,
        (Q - 1) / 88,        (Q - 1) / 32,         1,
        2,                   (Q - 1) / 8,
    };
    static int32_t a[N];
    const unsigned bounds = sizeof(BOUNDS) / sizeof(BOUNDS[0]);
    long bad_placed = 0, placed = 0, bad_random = 0, said_yes = 0;
    unsigned k;
    int position, fill, v, it, j;

    for (k = 0; k < bounds; k++) {
        const int32_t B = BOUNDS[k];
        const int32_t values[6] = { B - 1, B, -(B - 1), -B, B + 1, Q - 1 };

        for (position = 0; position < N; position++) {
            for (fill = 0; fill < 2; fill++) {
                for (v = 0; v < 6; v++) {
                    for (j = 0; j < N; j++) {
                        a[j] = fill ? ((j & 1) ? B - 1 : -(B - 1)) : 0;
                    }
                    a[position] = values[v];
                    bad_placed +=
                        (ama_dilithium_poly_chknorm_neon(a, B) != norm_reaches(a, B));
                    placed++;
                }
            }
        }
    }
    CHECK(bad_placed == 0,
          "norm check: %ld of %ld polynomials with one coefficient at the bound, at every "
          "position, for %u bounds, get the wrong verdict", bad_placed, placed, bounds);

    for (it = 0; it < 20000; it++) {
        const int32_t B = BOUNDS[(unsigned)it % bounds];
        int verdict;

        for (j = 0; j < N; j++) {
            a[j] = (int32_t)(prng() % (2ULL * Q - 1)) - (Q - 1);
            if (it & 1) {
                a[j] %= B;      /* inside the bound: the verdict is 0 */
            }
        }
        verdict = ama_dilithium_poly_chknorm_neon(a, B);
        bad_random += (verdict != norm_reaches(a, B));
        said_yes += (verdict == 1);
    }
    CHECK(bad_random == 0 && said_yes > 0 && said_yes < 20000,
          "norm check: %ld of 20000 random polynomials get the wrong verdict (%ld reach "
          "their bound)", bad_random, said_yes);
}

static void check_rounding(void) {
    static const int32_t GAMMA2[2] = { (Q - 1) / 88, (Q - 1) / 32 };
    static int32_t in[N], hi[N], lo[N], x[N], y[N];
    static uint8_t flags[N];
    long bad_caddq = 0, bad_p2r = 0, bad_dec = 0, bad_hint = 0, bad_alias = 0;
    int it, g, j;

    for (it = 0; it < 2048; it++) {
        for (j = 0; j < N; j++) {
            in[j] = (int32_t)(prng() % (4ULL * Q + 1)) - 2 * Q;
            flags[j] = (uint8_t)(prng() & 1);
        }

        memcpy(hi, in, sizeof(hi));
        ama_dilithium_poly_caddq_neon(hi);
        for (j = 0; j < N; j++) {
            bad_caddq += (hi[j] != (in[j] < 0 ? in[j] + Q : in[j]));
        }

        ama_dilithium_poly_power2round_neon(hi, lo, in);
        for (j = 0; j < N; j++) {
            int32_t want_lo;
            const int32_t want_hi = spec_power2round(in[j], &want_lo);
            bad_p2r += (hi[j] != want_hi || lo[j] != want_lo);
        }
        memcpy(x, in, sizeof(x));
        ama_dilithium_poly_power2round_neon(x, y, x);                       /* a1 == a */
        bad_alias += (memcmp(x, hi, sizeof(hi)) != 0 || memcmp(y, lo, sizeof(lo)) != 0);
        memcpy(y, in, sizeof(y));
        ama_dilithium_poly_power2round_neon(x, y, y);                       /* a0 == a */
        bad_alias += (memcmp(x, hi, sizeof(hi)) != 0 || memcmp(y, lo, sizeof(lo)) != 0);

        for (g = 0; g < 2; g++) {
            ama_dilithium_poly_decompose_neon(hi, lo, in, GAMMA2[g]);
            for (j = 0; j < N; j++) {
                int32_t want_lo;
                const int32_t want_hi = spec_decompose(in[j], GAMMA2[g], &want_lo);
                bad_dec += (hi[j] != want_hi || lo[j] != want_lo);
            }
            memcpy(x, in, sizeof(x));
            ama_dilithium_poly_decompose_neon(x, y, x, GAMMA2[g]);          /* a1 == a */
            bad_alias += (memcmp(x, hi, sizeof(hi)) != 0 || memcmp(y, lo, sizeof(lo)) != 0);
            memcpy(y, in, sizeof(y));
            ama_dilithium_poly_decompose_neon(x, y, y, GAMMA2[g]);          /* a0 == a */
            bad_alias += (memcmp(x, hi, sizeof(hi)) != 0 || memcmp(y, lo, sizeof(lo)) != 0);

            ama_dilithium_poly_use_hint_neon(hi, in, flags, GAMMA2[g]);
            for (j = 0; j < N; j++) {
                bad_hint += (hi[j] != spec_use_hint(in[j], flags[j], GAMMA2[g]));
            }
            memcpy(x, in, sizeof(x));
            ama_dilithium_poly_use_hint_neon(x, x, flags, GAMMA2[g]);       /* w == v */
            bad_alias += (memcmp(x, hi, sizeof(hi)) != 0);
        }
    }
    CHECK(bad_caddq == 0, "conditional add of q: %ld of %d random coefficients differ",
          bad_caddq, 2048 * N);
    CHECK(bad_p2r == 0, "Power2Round: %ld of %d random coefficients differ from FIPS 204",
          bad_p2r, 2048 * N);
    CHECK(bad_dec == 0,
          "Decompose: %ld of %d random coefficients, both values of gamma2, differ from "
          "FIPS 204", bad_dec, 2 * 2048 * N);
    CHECK(bad_hint == 0,
          "UseHint: %ld of %d random coefficients and hints, both values of gamma2, differ "
          "from FIPS 204", bad_hint, 2 * 2048 * N);
    CHECK(bad_alias == 0,
          "rounding: %ld of %d calls that write a result over the input differ", bad_alias,
          2048 * 8);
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
            if (a[i] == INT32_MIN && b[i] == INT32_MIN) {
                b[i] = 0; /* the one pair the kernel is not the formula on */
            }
        }
        ama_dilithium_poly_pointwise_neon(r, a, b);
        for (i = 0; i < N; i++) {
            bad_random += r[i] != montred((int64_t)a[i] * b[i]);
        }

        /* What the library passes: two outputs of the forward transform.
         * r * 2^32 is then a * b mod q. */
        for (i = 0; i < N; i++) {
            a[i] = (int32_t)(prng() % (18 * (uint64_t)Q - 1)) - (9 * Q - 1);
            b[i] = (int32_t)(prng() % (18 * (uint64_t)Q - 1)) - (9 * Q - 1);
        }
        ama_dilithium_poly_pointwise_neon(r, a, b);
        for (i = 0; i < N; i++) {
            bad_random += r[i] != montred((int64_t)a[i] * b[i]);
            bad_mod += mod_q((int64_t)r[i] * 4294967296LL) != mod_q((int64_t)a[i] * b[i]);
        }

        if (trial < 64) {
            memcpy(keep, a, sizeof(keep));
            ama_dilithium_poly_pointwise_neon(keep, keep, b);
            bad_alias += memcmp(keep, r, sizeof(keep)) != 0;
            memcpy(keep, b, sizeof(keep));
            ama_dilithium_poly_pointwise_neon(keep, a, keep);
            bad_alias += memcmp(keep, r, sizeof(keep)) != 0;
        }
    }

    /* Every pair of the edge values but (-2^31, -2^31), each at each of the
     * four lane positions. */
    for (x = 0; x < n_edge; x++) {
        for (y = 0; y < n_edge; y++) {
            if (edge[x] == INT32_MIN && edge[y] == INT32_MIN) {
                continue;
            }
            for (i = 0; i < N; i++) {
                a[i] = (int32_t)(prng() % (2 * (uint64_t)Q - 1)) - (Q - 1);
                b[i] = (int32_t)(prng() % (2 * (uint64_t)Q - 1)) - (Q - 1);
            }
            for (i = 0; i < 4; i++) {
                a[17 * 4 + 5 * i] = edge[x];
                b[17 * 4 + 5 * i] = edge[y];
            }
            ama_dilithium_poly_pointwise_neon(r, a, b);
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
    CHECK(bad_edge == 0 && edges == (long)n_edge * n_edge - 1,
          "pointwise product: %ld coefficients differ on %ld pairs of extremes (every pair but "
          "-2^31 * -2^31)",
          bad_edge, edges);
    CHECK(bad_alias == 0,
          "pointwise product: %ld of 128 calls that write over an operand differ", bad_alias);
}

/* dil_ntt_scalar and dil_invntt_scalar of src/c/ama_dilithium.c, statement
 * for statement, with the additions and subtractions wrapping: the library's
 * are defined only where they do not overflow, and there the two agree. */
static void ntt_ref(int32_t a[N], const int32_t zetas[N]) {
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

static void invntt_ref(int32_t a[N], const int32_t zetas[N]) {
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

static long transform_diff(const int32_t in[N], const int32_t zetas[N]) {
    static int32_t want[N], got[N];
    long bad = 0;
    int i;

    memcpy(want, in, sizeof(want));
    memcpy(got, in, sizeof(got));
    ntt_ref(want, zetas);
    ama_dilithium_ntt_neon(got, zetas);
    for (i = 0; i < N; i++) {
        bad += want[i] != got[i];
    }
    memcpy(want, in, sizeof(want));
    memcpy(got, in, sizeof(got));
    invntt_ref(want, zetas);
    ama_dilithium_invntt_neon(got, zetas);
    for (i = 0; i < N; i++) {
        bad += want[i] != got[i];
    }
    return bad;
}

static void check_transforms(void) {
    static int32_t in[N], zetas[N];
    long bad_random = 0, bad_reduced = 0, bad_extreme = 0;
    int trial, run, phase, i;

    for (trial = 0; trial < 2048; trial++) {
        /* A table of this file's own: the kernels are given their zetas,
         * and equal the scalar loops for any zeta but -2^31. */
        for (i = 0; i < N; i++) {
            zetas[i] = (int32_t)(prng() % (2 * (uint64_t)Q - 1)) - (Q - 1);
        }
        for (i = 0; i < N; i++) {
            in[i] = (int32_t)(uint32_t)prng();
        }
        bad_random += transform_diff(in, zetas);
        /* And on what the library passes: |a| < q. */
        for (i = 0; i < N; i++) {
            in[i] = (int32_t)(prng() % (2 * (uint64_t)Q - 1)) - (Q - 1);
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
}

int main(void) {
    printf("===========================================\n");
    printf("ML-DSA NEON kernels against the scalar loops and FIPS 204\n");
    printf("===========================================\n");

    check_wiring();
    check_reduce();
    check_add_sub();
    check_chknorm();
    check_rounding();
    check_transforms();
    check_pointwise();

    printf("\n%s: %d failure(s)\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}

#else /* no NEON kernels in this build */

int main(void) {
    printf("SKIP: this build has no ML-DSA NEON kernels (not AArch64, or "
           "AMA_ENABLE_NEON=OFF)\n");
    return 77;
}

#endif
