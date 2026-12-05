/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_kyber_montgomery.c
 * @brief ML-KEM's Montgomery reduction, held bit-identical to the signed
 *        form at every input of its documented domain.
 *
 * src/c/ama_kyber.c computes montgomery_reduce(a) = a * 2^-16 mod q (centred)
 * from the UNSIGNED residue ul = a * q^-1 mod 2^16, correcting by
 * (ul >> 15) * (q << 16), instead of sign-extending the residue the way the
 * reference does: the reference's `(int32_t)(int16_t)u` is emitted by gcc as
 * CWDE, which is not on Intel's Data Operand Independent Timing list, and u
 * is secret (tools/check_ct_operand.py --target kyber-decaps).  The two
 * forms are the same arithmetic only if the correction is exact everywhere
 * the function is called, and a coefficient off by one is a wrong shared
 * secret that no KAT is certain to reach.  So the claim is executed, at every
 * a with |a| <= 2^30 + 1: 2^31 + 3 inputs, contiguously, none sampled.
 *
 * That range holds every value a caller can form:
 *   - int16 x int16, |a| <= 2^30 -- basemul, the inverse NTT's final scaling
 *     and the forward NTT's butterflies;
 *   - zeta * (c - t) in the inverse NTT, |zeta| < q and |c - t| < 2^16, so
 *     |a| < 2^28.
 *
 * WHAT THIS REPLACED (2026-12-05).  The sweep used to be every a in
 * [-2^20, 2^20], the int16 x int16 products on a stride of 7 in each factor
 * and the zeta * (c - t) products on strides of 13 and 17: 93,737,395 inputs,
 * under a header and a comment in ama_kyber.c that both said "every".  A
 * reduction wrong at one input the strides stepped over passed it.
 *
 * The oracle is FIPS 203's form evaluated in 64-bit arithmetic, not another
 * implementation in this tree.
 */
#include <stdint.h>
#include <stdio.h>
#include "../../src/c/internal/ama_testing_exports.h"

#define KYBER_Q 3329

/* u = a * q^-1 mod 2^16 as a SIGNED 16-bit value; t = (a - u*q) / 2^16. */
static int16_t spec_montgomery(int32_t a) {
    const int64_t u = (int16_t)(uint16_t)((uint64_t)(int64_t)a * 62209u);
    return (int16_t)(((int64_t)a - u * KYBER_Q) >> 16);
}

/* The documented domain of montgomery_reduce: |a| <= 2^30 + 1. */
#define DOMAIN_MAX (((int32_t)1 << 30) + 1)

int main(void) {
    unsigned long long mismatches = 0, checked = 0;
    int32_t a = -DOMAIN_MAX;
    printf("ML-KEM montgomery_reduce: unsigned-residue form vs FIPS 203 signed form\n");
    for (;;) {
        const int16_t want = spec_montgomery(a);
        const int16_t got = ama_kyber_montgomery_reduce_for_test(a);
        checked++;
        if (want != got) {
            if (mismatches < 5u)
                printf("  FAIL a=%ld: spec=%d impl=%d\n", (long)a, want, got);
            mismatches++;
        }
        if (a == DOMAIN_MAX)
            break;
        a++;
    }
    printf("  %llu inputs checked, %llu mismatch(es)\n", checked, mismatches);
    /* 2^31 + 3: a loop that stopped short is not the claim above. */
    if (checked != 2147483651ull) {
        printf("FAIL: the sweep did not cover the domain\n");
        return 1;
    }
    if (mismatches) {
        printf("FAIL\n");
        return 1;
    }
    printf("PASS\n");
    return 0;
}
