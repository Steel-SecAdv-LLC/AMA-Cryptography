/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_kyber_poly_equiv.c
 * @brief Cross-implementation equivalence test for the ML-KEM-1024
 *        `kyber_poly_add` / `kyber_poly_sub` / `kyber_poly_reduce`
 *        dispatch slots against the inlined scalar reference in
 *        `src/c/ama_kyber.c`.
 *
 *        ALL THREE slots use **strict byte-identity** comparison.
 *
 *        `poly_reduce` used to be compared with a mod-q-tolerant
 *        comparator, justified by the SVE2 kernel using a *centered*
 *        Barrett (a `+ (1 << 25)` rounding term) that could pick a
 *        representative differing by exactly q.  That kernel no longer
 *        exists: `src/c/sve2/ama_kyber_sve2.c::barrett_reduce_scalar`
 *        is the truncating form, character-for-character the same
 *        computation as `barrett_reduce` in `src/c/ama_kyber.c` and as
 *        `barrett_reduce_neon`, and its own comment records the change.
 *        A tolerance kept for a convention nothing implements is an
 *        assertion weakened for no reason: it would accept a real
 *        off-by-q from a future kernel as readily as the one it was
 *        written for.  The range check that comparator also carried —
 *        outputs must stay inside [-2q, 2q] — is kept, as
 *        `check_reduce_range()`.
 *
 * Mirrors the multi-lane structure of `test_kyber_ntt_equiv.c`:
 *
 *   1. **Dispatched-pointer path** — exercises whichever helpers the
 *      runtime dispatcher installed: the SVE2 kernels on ARMv9, the
 *      NEON ones on the rest of AArch64, NULL on x86-64, where GCC and
 *      Clang vectorise the inline loop.  (Until 2026-12-05 this said
 *      NULL on every tier but SVE2, for the same reason on NEON; the
 *      portable source is compiled without the SIMD register file on
 *      AArch64 and nothing vectorised the loop there.)  When the
 *      dispatched slot is NULL on this build the lane logs INFO and
 *      skips, mirroring the kyber_ntt convention.
 *   2. **Direct per-ISA SIMD-symbol path** — for every `AMA_HAVE_*_IMPL`
 *      macro defined at build time, references the SVE2 kernel symbols
 *      directly (bypassing the dispatcher's auto-tune, which on noisy
 *      hosts can demote SVE2 back to generic).  Each direct lane is
 *      runtime-ISA-gated via `ama_has_arm_sve2()` so kernels compiled
 *      into the build do not SIGILL on CPUs that lack the ISA.
 *
 * SKIP semantics: the test exits with code 77 only if NONE of the
 * direct lanes was exercised AND the dispatched lane found no SIMD
 * helper installed (truly scalar build on a scalar runtime).
 *
 * If this test fails, the dispatched Kyber poly helpers diverge from
 * the scalar baseline used inside `poly_add` / `poly_sub` /
 * `poly_reduce` — every ML-KEM-1024 encapsulation / decapsulation
 * would silently miscompute and break interop with every standards-
 * conformant peer.  The trailing `poly_reduce` after `poly_add` in
 * production code is load-bearing (see the comment in `src/c/ama_kyber.c`),
 * so a divergence in any of the three helpers is observable end-to-end.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ama_cryptography.h"
#include "ama_cpuid.h"
#include "ama_dispatch.h"

/* Direct-symbol forward declarations for the per-ISA poly helpers.
 * Mirrors test_kyber_ntt_equiv.c — exercises the SIMD kernel
 * regardless of what the dispatch auto-tune picks at init. */
#if defined(AMA_HAVE_SVE2_IMPL) && (defined(__aarch64__) || defined(_M_ARM64))
extern void ama_kyber_poly_add_sve2(int16_t r[256],
                                     const int16_t a[256],
                                     const int16_t b[256]);
extern void ama_kyber_poly_sub_sve2(int16_t r[256],
                                     const int16_t a[256],
                                     const int16_t b[256]);
extern void ama_kyber_poly_reduce_sve2(int16_t poly[256]);
#endif

#define KYBER_N 256
#define KYBER_Q 3329

/* Barrett reduction reference — verbatim from `src/c/ama_kyber.c`
 * (the inline scalar in `poly_reduce`).
 *
 * Contract: output is congruent to `a` modulo q and lies in [0, q] —
 * measured here by check_reduce_image_exhaustive() below, which
 * enumerates all 65,536 int16 inputs; not asserted.
 * Not [-q+1, q-1]: q itself is attainable, for the nine inputs that are
 * exact negative multiples of q from -3329 down to -29961 (a == -q
 * yields t == -2 via the arithmetic right shift, so the return value is
 * a - t*q == +q).  Never negative: the truncating shift floors toward
 * -infinity and always undershoots the quotient.  `check_reduce_range()`
 * below bounds the representative at exactly that, [0, q].
 *
 * It used to say "±q" and bound at [-2q, 2q].  The -q half has no
 * witness, and the 4x-loose positive bound is the difference between a
 * range check that can reject an off-by-q or sign-flipped kernel and one
 * that cannot.
 *
 * Every wired kernel computes this SAME truncating formula — the
 * production scalar `barrett_reduce`, `barrett_reduce_neon` (vqdmulhq
 * >>15 then >>11, also unrounded) and the SVE2
 * `barrett_reduce_scalar` — so byte-identity is the right comparison
 * for `poly_reduce` as much as for the non-reducing add/sub.  A kernel
 * that adopts a different Barrett convention would be a deliberate
 * change to what the dispatch table may substitute for what, and it
 * should land with the comparison it needs rather than find a
 * pre-loosened one waiting. */
static int16_t barrett_reduce_ref(int16_t a) {
    const int32_t v = ((1 << 26) + KYBER_Q / 2) / KYBER_Q;
    int32_t t = (v * (int32_t)a) >> 26;
    t *= KYBER_Q;
    return (int16_t)(a - t);
}

/* Scalar reference helpers — match the inlined scalar fallback paths
 * inside poly_add / poly_sub / poly_reduce when their dispatch slot
 * is NULL. */
static void scalar_poly_add(int16_t r[KYBER_N],
                             const int16_t a[KYBER_N],
                             const int16_t b[KYBER_N]) {
    for (int i = 0; i < KYBER_N; i++) r[i] = (int16_t)(a[i] + b[i]);
}
static void scalar_poly_sub(int16_t r[KYBER_N],
                             const int16_t a[KYBER_N],
                             const int16_t b[KYBER_N]) {
    for (int i = 0; i < KYBER_N; i++) r[i] = (int16_t)(a[i] - b[i]);
}
static void scalar_poly_reduce(int16_t r[KYBER_N]) {
    for (int i = 0; i < KYBER_N; i++) r[i] = barrett_reduce_ref(r[i]);
}

/* xorshift64* PRNG — deterministic seed; same recipe as
 * test_kyber_ntt_equiv.c so the two suites share a coverage profile. */
static uint64_t xs_state = 0xC0FFEEC0DEDEFACEULL;
static uint64_t xs_next(void) {
    uint64_t x = xs_state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    xs_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static int cmp_poly(const int16_t a[KYBER_N], const int16_t b[KYBER_N],
                    const char *label, int trial) {
    for (int i = 0; i < KYBER_N; i++) {
        if (a[i] != b[i]) {
            fprintf(stderr,
                    "FAIL: %s trial %d, coeff %d: scalar=%d simd=%d\n",
                    label, trial, i, (int)a[i], (int)b[i]);
            return 1;
        }
    }
    return 0;
}

/* Range guard for `poly_reduce`, applied alongside the strict
 * byte-identity comparison.
 *
 * This is the half of the old mod-q-tolerant comparator worth keeping:
 * an output that agrees with the reference but has blown up in
 * magnitude would still break the caller, and byte-identity alone
 * cannot see that (both sides would have to be wrong the same way, but
 * both sides ARE the same formula, so the check is on the formula's
 * output range rather than on the two agreeing).
 *
 * The bound is [0, q] rather than the canonical [-q+1, q-1]: q itself is
 * attainable (a == -q yields t == -2 via the arithmetic right shift, so
 * the return value is a - t*q == +q), which is cryptographically correct
 * because every downstream consumer re-reduces before bit extraction.
 * Negative outputs are not attainable at all — the truncating shift
 * floors toward -infinity and always undershoots the quotient — so the
 * old [-2q, 2q] admitted a whole sign the formula cannot produce and was
 * 4x loose on the side it could. */
static int check_reduce_range(const int16_t a[KYBER_N], const int16_t b[KYBER_N],
                              const char *label, int trial) {
    for (int i = 0; i < KYBER_N; i++) {
        if (a[i] < 0 || a[i] > KYBER_Q ||
            b[i] < 0 || b[i] > KYBER_Q) {
            fprintf(stderr,
                    "FAIL: %s trial %d, coeff %d: out of the measured "
                    "Barrett image (scalar=%d simd=%d, expected [0,%d])\n",
                    label, trial, i, (int)a[i], (int)b[i], KYBER_Q);
            return 1;
        }
    }
    return 0;
}

/* The [0, q] output-image contract, measured by enumeration.
 *
 * The reference's contract comment says the image "is measured here by
 * enumerating all 65,536 int16 inputs, not asserted" — and for a while no
 * enumeration existed anywhere in the file; check_reduce_range() only
 * inspects outputs of the randomly drawn production-range inputs.  A
 * claimed-but-absent enumeration is the same defect class as a
 * claimed-but-absent test.  This IS the enumeration: every int16 input,
 * asserting both halves of the contract — the [0, q] image and
 * congruence mod q.  Microseconds of work. */
static int check_reduce_image_exhaustive(void) {
    int fail = 0;
    int q_witnesses = 0;
    for (int32_t input = INT16_MIN; input <= INT16_MAX; input++) {
        int16_t out = barrett_reduce_ref((int16_t)input);
        if (out < 0 || out > KYBER_Q) {
            printf("  [FAIL] barrett_reduce_ref(%d) = %d outside [0, %d]\n",
                   (int)input, (int)out, KYBER_Q);
            fail++;
        }
        if (((int32_t)out - input) % KYBER_Q != 0) {
            printf("  [FAIL] barrett_reduce_ref(%d) = %d not congruent mod q\n",
                   (int)input, (int)out);
            fail++;
        }
        if (out == KYBER_Q) q_witnesses++;
    }
    /* The comment's sharpest claim: q itself is attained, by exactly the
     * nine exact negative multiples of q from -3329 down to -29961. */
    if (q_witnesses != 9) {
        printf("  [FAIL] expected exactly 9 inputs reducing to q, measured %d\n",
               q_witnesses);
        fail++;
    }
    if (fail == 0) {
        printf("  [ OK ] all 65,536 int16 inputs land in [0, %d], congruent, "
               "9 attain q\n", KYBER_Q);
    }
    return fail;
}

int main(void) {
    printf("Kyber poly_{add,sub,reduce} multi-lane equivalence\n");
    printf("==========================================\n");

    const ama_dispatch_table_t *dt = ama_get_dispatch_table();
    int fail = 0;
    const int N_TRIALS = 1024;
    int any_lane_exercised = 0;

    printf("\n[0] barrett_reduce_ref output image, exhaustively\n");
    fail += check_reduce_image_exhaustive();

    /* Working buffers.  Inputs are drawn from xs_next() over the
     * full [-q+1, q-1] coefficient range — the worst case for the
     * post-add/sub `poly_reduce` Barrett reduction (sum/diff lands
     * in [-2(q-1), 2(q-1)] which is well within int16 range). */
    int16_t a[KYBER_N], b[KYBER_N];
    int16_t poly_s[KYBER_N];
    int16_t poly_v[KYBER_N];

    /* --------------------------------------------------------------
     * Lane 1: dispatched-pointer path.
     *
     * The three helpers are independent slots in the dispatch table —
     * a host might wire one and not the others.  Test each slot
     * conditionally so a partial wiring still gets coverage on the
     * slot(s) it installed.
     * -------------------------------------------------------------- */
    if (dt->kyber_poly_add != NULL) {
        any_lane_exercised = 1;
        for (int trial = 0; trial < N_TRIALS; trial++) {
            for (int i = 0; i < KYBER_N; i++) {
                a[i] = (int16_t)(xs_next() % (2 * KYBER_Q - 1)) - (KYBER_Q - 1);
                b[i] = (int16_t)(xs_next() % (2 * KYBER_Q - 1)) - (KYBER_Q - 1);
            }
            scalar_poly_add(poly_s, a, b);
            dt->kyber_poly_add(poly_v, a, b);
            fail += cmp_poly(poly_s, poly_v, "dispatched poly_add", trial);
            if (fail && trial >= 2) break;
        }
        if (fail) return 1;
        printf("PASS: dispatched poly_add lane, %d trials\n", N_TRIALS);
    } else {
        printf("INFO: dispatcher leaves kyber_poly_add NULL on this build/CPU\n");
    }

    if (dt->kyber_poly_sub != NULL) {
        any_lane_exercised = 1;
        for (int trial = 0; trial < N_TRIALS; trial++) {
            for (int i = 0; i < KYBER_N; i++) {
                a[i] = (int16_t)(xs_next() % (2 * KYBER_Q - 1)) - (KYBER_Q - 1);
                b[i] = (int16_t)(xs_next() % (2 * KYBER_Q - 1)) - (KYBER_Q - 1);
            }
            scalar_poly_sub(poly_s, a, b);
            dt->kyber_poly_sub(poly_v, a, b);
            fail += cmp_poly(poly_s, poly_v, "dispatched poly_sub", trial);
            if (fail && trial >= 2) break;
        }
        if (fail) return 1;
        printf("PASS: dispatched poly_sub lane, %d trials\n", N_TRIALS);
    } else {
        printf("INFO: dispatcher leaves kyber_poly_sub NULL on this build/CPU\n");
    }

    if (dt->kyber_poly_reduce != NULL) {
        any_lane_exercised = 1;
        for (int trial = 0; trial < N_TRIALS; trial++) {
            for (int i = 0; i < KYBER_N; i++) {
                /* The whole int16 domain, not [-(2q-2), 2q-2].  That
                 * narrower range was the documented production input
                 * range, and it was wrong: polyvec_basemul_acc in
                 * src/c/ama_kyber.c hands `poly_reduce` sums of up to
                 * four basemul outputs, magnitudes up to about 4 * 3554.
                 * The kernels must agree byte-for-byte with the reference
                 * on every int16, and [0] above has already enumerated
                 * the reference's image over that domain. */
                int v = (int)(xs_next() & 0xFFFFu) - 32768;
                poly_s[i] = poly_v[i] = (int16_t)v;
            }
            scalar_poly_reduce(poly_s);
            dt->kyber_poly_reduce(poly_v);
            fail += cmp_poly(poly_s, poly_v, "dispatched poly_reduce", trial);
            fail += check_reduce_range(poly_s, poly_v, "dispatched poly_reduce", trial);
            if (fail && trial >= 2) break;
        }
        if (fail) return 1;
        printf("PASS: dispatched poly_reduce lane, %d trials\n", N_TRIALS);
    } else {
        printf("INFO: dispatcher leaves kyber_poly_reduce NULL on this build/CPU\n");
    }

    /* --------------------------------------------------------------
     * Lane 2: direct per-ISA SIMD-symbol path.
     *
     * The SVE2 kernels by address, here.  The NEON kernels by address
     * are in tests/c/test_kyber_neon_equiv.c, with the four other
     * ML-KEM loops of that tier and every int16 input of the Barrett
     * one; on an AArch64 host without SVE2 lane 1 above is those
     * kernels too.
     * -------------------------------------------------------------- */
#if defined(AMA_HAVE_SVE2_IMPL) && (defined(__aarch64__) || defined(_M_ARM64))
    if (ama_has_arm_sve2()) {
        any_lane_exercised = 1;
        for (int trial = 0; trial < N_TRIALS; trial++) {
            for (int i = 0; i < KYBER_N; i++) {
                a[i] = (int16_t)(xs_next() % (2 * KYBER_Q - 1)) - (KYBER_Q - 1);
                b[i] = (int16_t)(xs_next() % (2 * KYBER_Q - 1)) - (KYBER_Q - 1);
            }
            scalar_poly_add(poly_s, a, b);
            ama_kyber_poly_add_sve2(poly_v, a, b);
            fail += cmp_poly(poly_s, poly_v, "direct SVE2 poly_add", trial);

            scalar_poly_sub(poly_s, a, b);
            ama_kyber_poly_sub_sve2(poly_v, a, b);
            fail += cmp_poly(poly_s, poly_v, "direct SVE2 poly_sub", trial);

            for (int i = 0; i < KYBER_N; i++) {
                /* See the dispatched-lane comment above for the
                 * input-range rationale: restrict to the production
                 * `poly_reduce` input contract of [-(2q-2), 2q-2]. */
                int v = (int)(xs_next() % (uint64_t)(2 * (2 * KYBER_Q - 2) + 1))
                         - (2 * KYBER_Q - 2);
                poly_s[i] = poly_v[i] = (int16_t)v;
            }
            scalar_poly_reduce(poly_s);
            ama_kyber_poly_reduce_sve2(poly_v);
            fail += cmp_poly(poly_s, poly_v, "direct SVE2 poly_reduce", trial);
            fail += check_reduce_range(poly_s, poly_v, "direct SVE2 poly_reduce", trial);

            if (fail && trial >= 2) break;
        }
        if (fail) return 1;
        printf("PASS: direct SVE2 poly_{add,sub,reduce} lane, %d trials\n", N_TRIALS);
    } else {
        printf("INFO: direct SVE2 lane skipped — kernel compiled in but "
               "runtime CPU lacks the ISA\n");
    }
#endif

    /* The exhaustive reference enumeration ([0]) runs on EVERY build; a
     * failure there is a broken reference, which the SIMD-lane skip must
     * not convert into exit 77. */
    if (fail) {
        printf("==========================================\n");
        return 1;
    }
    if (!any_lane_exercised) {
        printf("SKIP: no SIMD Kyber poly helper on this build/CPU\n");
        printf("==========================================\n");
        return 77;
    }
    printf("==========================================\n");
    return 0;
}
