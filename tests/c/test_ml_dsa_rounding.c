/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * ML-DSA's coefficient-rounding loops compute FIPS 204's functions, on
 * every input they can be given.
 *
 * WHY THIS FILE EXISTS
 *
 * The conditional add of q, Power2Round (FIPS 204 Algorithm 35), Decompose
 * (Algorithm 36) and UseHint (Algorithm 40) each run over whole polynomials
 * in key generation, signing and verification.  Their masks are selects to a
 * compiler, and a compiler that could see them made branches on secret
 * coefficients of two (docs/constant-time-testing.md, "The adversarial
 * build").  Behind the optimiser barrier the scalar loops cannot be
 * vectorised, and ML-DSA signing cost 6.5% more instructions for it.  On
 * x86-64 the loops are therefore written out in SSE2: a second
 * implementation of each function, four coefficients at a time, with the
 * multiplications by q, 1025, 11275 and 2*gamma2 each decomposed into what
 * SSE2 has.
 *
 * A second implementation of a rounding function is exactly where a
 * signature scheme breaks quietly.  A Decompose that is wrong on one
 * coefficient value in eight million signs and verifies against itself, and
 * fails against every other implementation only for the messages that reach
 * that value.  The known-answer vectors pass through each loop a few
 * thousand times; they do not enumerate its domain.  This file does.
 *
 * WHAT IT CHECKS
 *
 * The oracle is FIPS 204's own definition of each function, evaluated here
 * with the remainder operator -- not the library's scalar form, and not
 * another implementation.  The loops are reached through
 * ama_dilithium_test_rounding (testing archive), which runs the functions
 * the library itself calls on a polynomial of this file's choosing:
 *
 *   conditional add of q   every a in [-2q, 2q]           (callers: (-q, q))
 *   Power2Round            every r in [-2q, 2q]           (callers: [0, q))
 *   Decompose              every r in [-2q, 2q], each parameter set
 *   UseHint                every r in [-2q, 2q], each parameter set, with
 *                          and without a hint
 *
 * The three functions of FIPS 204 are defined on r mod q, so a loop must
 * reduce first, and the ranges are wider than a canonical coefficient to
 * hold it to that.  UseHint is run twice over each polynomial, with a hint
 * on every third coefficient and then on the other two, so that every value
 * meets both hint states and no group of four has one state in every lane.
 *
 * Where the build has no SSE2 loops (ama_dilithium_test_rounding_is_sse2
 * returns 0) the same rows hold what runs instead to the same definitions:
 * on AArch64 the NEON kernels of src/c/neon/ama_dilithium_neon.c, which the
 * dispatcher installs in the four slots the loops consult (a third
 * implementation, written when the portable source lost the SIMD register
 * file there), and the scalar loops anywhere else.  The banner says which.
 *
 * LABELS (AGENTS.md section 6.4)
 *
 * The exhaustive rows are PINs on an x86-64 build: each fails when the SSE2
 * form of its loop is altered (the mutations and the rows they fail are in
 * CHANGELOG, 2026-12-05).  They are PINs on an AArch64 build too, where the
 * loops are the NEON kernels: eight mutations of those kernels (a
 * conditional add that adds nothing, a low part left uncentred in
 * Power2Round and in Decompose, a wrong multiplier, a missing clamp, hint
 * flags paired or halved the wrong way, a missing wrap, a step at r0 == 0)
 * each fail rows here under QEMU (same CHANGELOG date, the NEON entry).
 * The refusals of an unknown operation, an unknown
 * parameter set and a missing buffer are RANGE: they exercise the hook's
 * own argument check and were not mutation-tested.
 */

#include <stdint.h>
#include <stdio.h>
#include "ama_cryptography.h"
#include "ama_dispatch.h"
#include "../../src/c/internal/ama_testing_exports.h"

#define Q 8380417
#define D 13
#define N 256

enum { OP_CADDQ = 0, OP_POWER2ROUND = 1, OP_DECOMPOSE = 2, OP_USE_HINT = 3 };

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

/* r mod q, in [0, q). */
static int32_t mod_q(int32_t r) {
    const int32_t m = r % Q;
    return m < 0 ? m + Q : m;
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

typedef struct {
    ama_ml_dsa_param_set_t ps;
    const char *name;
    int32_t gamma2;
} param_row;

/* FIPS 204 Table 1. */
static const param_row SETS[] = {
    { AMA_ML_DSA_44, "ML-DSA-44", (Q - 1) / 88 },
    { AMA_ML_DSA_65, "ML-DSA-65", (Q - 1) / 32 },
    { AMA_ML_DSA_87, "ML-DSA-87", (Q - 1) / 32 },
};

/* Every value in [lo, hi] through one operation; returns how many differed
 * from the definition, or -1 if the hook refused. */
static long sweep(const param_row *P, int operation, int32_t lo, int32_t hi) {
    static int32_t in[N], high[N], low[N];
    static uint8_t hints[N];
    long bad = 0;
    int64_t start;
    const int passes = (operation == OP_USE_HINT) ? 2 : 1;

    for (start = lo; start <= (int64_t)hi; start += N) {
        const int64_t left = (int64_t)hi - start + 1;
        const unsigned valid = (left < N) ? (unsigned)left : N;
        unsigned j;
        int pass;

        /* A short last block is padded with the range's last value: every
         * lane holds an input from the range, and only the first `valid`
         * results are compared. */
        for (j = 0; j < N; j++) {
            in[j] = (int32_t)((j < valid) ? start + j : (int64_t)hi);
        }
        for (pass = 0; pass < passes; pass++) {
            for (j = 0; j < N; j++) {
                hints[j] = (uint8_t)(((j % 3) == 0) ^ pass);
            }
            if (ama_dilithium_test_rounding(P->ps, operation, in, hints, high, low) != 0) {
                return -1;
            }
            for (j = 0; j < valid; j++) {
                int32_t want_low = 0, want_high;
                switch (operation) {
                case OP_CADDQ:
                    want_high = in[j] < 0 ? in[j] + Q : in[j];
                    break;
                case OP_POWER2ROUND:
                    want_high = spec_power2round(in[j], &want_low);
                    break;
                case OP_DECOMPOSE:
                    want_high = spec_decompose(in[j], P->gamma2, &want_low);
                    break;
                default:
                    want_high = spec_use_hint(in[j], hints[j], P->gamma2);
                    break;
                }
                if (high[j] != want_high ||
                    ((operation == OP_POWER2ROUND || operation == OP_DECOMPOSE) &&
                     low[j] != want_low)) {
                    if (bad < 3) {
                        printf("  input %ld (hint %u): got (%ld, %ld), FIPS 204 gives (%ld, %ld)\n",
                               (long)in[j], (unsigned)hints[j], (long)high[j], (long)low[j],
                               (long)want_high, (long)want_low);
                    }
                    bad++;
                }
            }
        }
    }
    return bad;
}

static void exhaustive(const param_row *P, int operation, int32_t lo, int32_t hi,
                       const char *what, const char *set) {
    const long bad = sweep(P, operation, lo, hi);
    CHECK(bad == 0, "%s%s%s: %ld of %ld inputs in [%ld, %ld] differ from FIPS 204's definition",
          what, set[0] ? ", " : "", set, bad, (long)hi - (long)lo + 1, (long)lo, (long)hi);
}

int main(void) {
    static int32_t in[N], high[N], low[N];
    static uint8_t hints[N];
    const ama_ml_dsa_param_set_t unknown_set = (ama_ml_dsa_param_set_t)0x7fff;
    size_t n;

    printf("===========================================\n");
    printf("ML-DSA rounding loops against FIPS 204 Algorithms 35, 36 and 40\n");
    printf("===========================================\n");
    {
        const ama_dispatch_table_t *dt = ama_get_dispatch_table();
        const int kernels = (dt->dilithium_poly_caddq != NULL) +
                            (dt->dilithium_poly_power2round != NULL) +
                            (dt->dilithium_poly_decompose != NULL) +
                            (dt->dilithium_poly_use_hint != NULL);
        printf("loops under test: %s\n",
               ama_dilithium_test_rounding_is_sse2() ? "SSE2, four coefficients to a step"
               : kernels == 4 ? "the dispatched kernels, four coefficients to a step"
               : kernels == 0 ? "scalar"
                              : "scalar and dispatched kernels, mixed");
    }

    exhaustive(&SETS[0], OP_CADDQ, -2 * Q, 2 * Q, "conditional add of q", "");
    exhaustive(&SETS[0], OP_POWER2ROUND, -2 * Q, 2 * Q, "Power2Round", "");
    for (n = 0; n < sizeof(SETS) / sizeof(SETS[0]); n++) {
        exhaustive(&SETS[n], OP_DECOMPOSE, -2 * Q, 2 * Q, "Decompose", SETS[n].name);
        exhaustive(&SETS[n], OP_USE_HINT, -2 * Q, 2 * Q, "UseHint, with and without a hint",
                   SETS[n].name);
    }

    /* A range that ends inside a polynomial, and inside a group of four. */
    exhaustive(&SETS[0], OP_DECOMPOSE, Q - 259, Q - 1, "Decompose, a range of 259",
               SETS[0].name);
    exhaustive(&SETS[1], OP_CADDQ, -1, 1, "conditional add of q, a range of 3", "");

    /* RANGE: the hook's own refusals. */
    CHECK(ama_dilithium_test_rounding(AMA_ML_DSA_65, 4, in, hints, high, low) == -1,
          "an unknown operation (4) is refused");
    CHECK(ama_dilithium_test_rounding(AMA_ML_DSA_65, -1, in, hints, high, low) == -1,
          "an unknown operation (-1) is refused");
    CHECK(ama_dilithium_test_rounding(unknown_set, OP_DECOMPOSE, in, hints, high, low) == -1,
          "Decompose for an unknown parameter set is refused");
    CHECK(ama_dilithium_test_rounding(unknown_set, OP_USE_HINT, in, hints, high, low) == -1,
          "UseHint for an unknown parameter set is refused");
    CHECK(ama_dilithium_test_rounding(unknown_set, OP_CADDQ, in, NULL, high, NULL) == 0,
          "the conditional add of q reads no parameter set, hint or low buffer");
    CHECK(ama_dilithium_test_rounding(AMA_ML_DSA_65, OP_DECOMPOSE, NULL, hints, high, low) == -1 &&
              ama_dilithium_test_rounding(AMA_ML_DSA_65, OP_DECOMPOSE, in, hints, NULL, low) == -1 &&
              ama_dilithium_test_rounding(AMA_ML_DSA_65, OP_DECOMPOSE, in, hints, high, NULL) == -1 &&
              ama_dilithium_test_rounding(AMA_ML_DSA_65, OP_POWER2ROUND, in, hints, high, NULL) == -1 &&
              ama_dilithium_test_rounding(AMA_ML_DSA_65, OP_USE_HINT, in, NULL, high, low) == -1,
          "a missing buffer is refused");

    printf("\n%s: %d failure(s)\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}
