/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_kyber_cbd2_equiv.c
 * @brief Byte-for-byte equivalence test: dispatch-resolved CBD2 path
 *        (ama_kyber_cbd2_avx2 where AVX2 is present, ama_kyber_cbd2_neon
 *        on AArch64, NULL otherwise) vs. the scalar CBD2 reference
 *        lifted from kyber_poly_cbd_eta().
 *
 * Routes through ama_get_dispatch_table()->kyber_cbd2, so the test:
 *   - Links on builds where neither kernel is compiled.
 *   - Does not execute an AVX2 instruction on an x86-64 host that
 *     lacks AVX2 at runtime (CPUID-guarded by the dispatch init).
 *   - SKIPs when the dispatcher leaves the pointer NULL and the build
 *     has no kernel to reach by address either.
 *
 * If this test fails, the dispatched CBD2 implementation will
 * diverge from the generic path used inside kyber_poly_cbd_eta(),
 * which would silently corrupt ML-KEM-1024 noise polynomials.
 */

#include "ama_cryptography.h"
#include "ama_cpuid.h"
#include "ama_dispatch.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

/* Direct-symbol forward declarations for the CBD2 kernels.  This test
 * exercises:
 *
 *   - The dispatched pointer (lane 1).
 *   - The direct AVX2 or NEON symbol where the build compiled it in
 *     (lane 2), which holds the kernel whatever the dispatcher chose.
 *   - On an AArch64 build with the NEON kernels, that the slot holds
 *     the NEON one (lane 3).
 *
 * Lane 3 used to assert the opposite: that the slot was NULL on the NEON
 * and SVE2 tiers, failing with "extending the direct-symbol lane is
 * REQUIRED" if a kernel was ever wired there, so that the wiring could not
 * arrive without its test.  It was wired on 2026-12-05 (the generic loop
 * cannot be vectorised on AArch64 since the portable source lost the SIMD
 * register file), that assertion fired, and this is the extension it asked
 * for.  tests/c/test_kyber_neon_equiv.c holds the same kernel to FIPS 203
 * Algorithm 8 with every octet value at every position.
 */
#if defined(AMA_HAVE_AVX2_IMPL) && (defined(__x86_64__) || defined(_M_X64))
extern void ama_kyber_cbd2_avx2(int16_t poly[256], const uint8_t buf[128]);
#endif
#if defined(AMA_HAVE_NEON_IMPL) && defined(__aarch64__)
extern void ama_kyber_cbd2_neon(int16_t poly[256], const uint8_t buf[128]);
#endif

/* Scalar reference, lifted verbatim from kyber_poly_cbd_eta() generic path. */
static void scalar_cbd2(int16_t poly[256], const uint8_t buf[128]) {
    unsigned int i, j;
    uint32_t t, d;
    int16_t a, b;
    for (i = 0; i < 256 / 8; i++) {
        t = buf[4*i] | ((uint32_t)buf[4*i + 1] << 8) |
            ((uint32_t)buf[4*i + 2] << 16) | ((uint32_t)buf[4*i + 3] << 24);
        d = t & 0x55555555;
        d += (t >> 1) & 0x55555555;
        for (j = 0; j < 8; j++) {
            a = (int16_t)((d >> (4*j + 0)) & 0x3);
            b = (int16_t)((d >> (4*j + 2)) & 0x3);
            poly[8*i + j] = a - b;
        }
    }
}

static int failed  = 0;
static int passed  = 0;
static int skipped = 0;

#define CHECK(cond, msg) do {                                   \
    if (!(cond)) { printf("  FAIL: %s\n", msg); failed++; }     \
    else         { printf("  PASS: %s\n", msg); passed++; }     \
} while (0)

/* Lane 2: one kernel by address (bypasses dispatch entirely, and pins the
 * kernel itself rather than the wiring). */
#if (defined(AMA_HAVE_AVX2_IMPL) && (defined(__x86_64__) || defined(_M_X64))) || \
    (defined(AMA_HAVE_NEON_IMPL) && defined(__aarch64__))
static void check_direct(ama_kyber_cbd2_fn kernel, const char *name) {
    uint8_t buf[128];
    int16_t ref[256], got[256];
    char msg[96];
    int trial, mismatched = -1;

    printf("  --- direct %s symbol lane ---\n", name);

    memset(buf, 0, sizeof(buf));
    scalar_cbd2(ref, buf);
    memset(got, 0xFF, sizeof(got));
    kernel(got, buf);
    snprintf(msg, sizeof(msg), "direct %s: all-zero byte-identical to scalar", name);
    CHECK(memcmp(ref, got, sizeof(ref)) == 0, msg);

    memset(buf, 0xFF, sizeof(buf));
    scalar_cbd2(ref, buf);
    memset(got, 0x00, sizeof(got));
    kernel(got, buf);
    snprintf(msg, sizeof(msg), "direct %s: all-0xFF byte-identical to scalar", name);
    CHECK(memcmp(ref, got, sizeof(ref)) == 0, msg);

    for (trial = 0; trial < 64 && mismatched < 0; trial++) {
        uint32_t seed = 0xDEADBEEFu ^ (uint32_t)trial;
        for (int i = 0; i < 128; i++) {
            seed = seed * 1664525u + 1013904223u;
            buf[i] = (uint8_t)(seed >> 24);
        }
        scalar_cbd2(ref, buf);
        memset(got, 0xAA, sizeof(got));
        kernel(got, buf);
        if (memcmp(ref, got, sizeof(ref)) != 0) {
            mismatched = trial;
        }
    }
    snprintf(msg, sizeof(msg), "direct %s: byte-identical across 64 random trials", name);
    if (mismatched >= 0) {
        printf("  direct %s trial %d mismatch\n", name, mismatched);
    }
    CHECK(mismatched < 0, msg);
}
#endif

static int check_cbd2(const ama_dispatch_table_t *dt,
                      const char *label, const uint8_t buf[128]) {
    int16_t ref[256];
    int16_t got[256];
    scalar_cbd2(ref, buf);

    if (dt->kyber_cbd2 == NULL) {
        printf("  SKIP: %s (no dispatched CBD2 on this build/CPU)\n", label);
        skipped++;
        return 1;
    }

    memset(got, 0xFF, sizeof(got));   /* canary: catches uninit-writes */
    dt->kyber_cbd2(got, buf);

    int ok = (memcmp(ref, got, sizeof(ref)) == 0);
    char msg[96];
    snprintf(msg, sizeof(msg), "%s: dispatched CBD2 byte-identical to scalar", label);
    CHECK(ok, msg);
    return ok;
}

int main(void) {
    printf("===========================================\n");
    printf("Dispatched CBD2 vs scalar CBD2 equivalence test\n");
    printf("===========================================\n\n");

    const ama_dispatch_table_t *dt = ama_get_dispatch_table();
    const ama_dispatch_info_t  *di = ama_get_dispatch_info();

    /* Lane 3: where the build has the NEON kernels the slot holds this one
     * (no SVE2 CBD2 exists, and the auto-tune does not time the slot). */
#if defined(AMA_HAVE_NEON_IMPL) && defined(__aarch64__)
    CHECK(di != NULL && di->kyber >= AMA_IMPL_NEON && dt->kyber_cbd2 == ama_kyber_cbd2_neon,
          "the kyber_cbd2 slot holds the NEON kernel");
    check_direct(ama_kyber_cbd2_neon, "NEON");
#else
    (void)di;
#endif

#if defined(AMA_HAVE_AVX2_IMPL) && (defined(__x86_64__) || defined(_M_X64))
    if (ama_has_avx2()) {
        check_direct(ama_kyber_cbd2_avx2, "AVX2");
    }
#endif

    if (dt->kyber_cbd2 == NULL) {
        printf("  note: dispatched CBD2 is NULL on this build/CPU; all\n"
               "        dispatched cases will SKIP.  The generic inline fallback\n"
               "        in kyber_poly_cbd_eta() is still exercised by\n"
               "        test_kat / test_kyber_cpa.\n\n");
    }

    printf("  --- dispatched-pointer lane ---\n");
    /* All-zero input: every coefficient must be 0. */
    {
        uint8_t buf[128] = {0};
        (void)check_cbd2(dt, "all-zero", buf);
    }

    /* All-ones input: each 4-bit nibble of d becomes (1+1) + (1+1) = ... let
     * the scalar reference be the arbiter of what it "should" produce. */
    {
        uint8_t buf[128];
        memset(buf, 0xFF, sizeof(buf));
        (void)check_cbd2(dt, "all-0xFF", buf);
    }

    /* Alternating bit patterns: exercises asymmetry between the a-bits
     * and b-bits of the CBD construction. */
    {
        uint8_t buf[128];
        memset(buf, 0xAA, sizeof(buf));
        (void)check_cbd2(dt, "all-0xAA", buf);

        memset(buf, 0x55, sizeof(buf));
        (void)check_cbd2(dt, "all-0x55", buf);
    }

    /* Pseudo-random inputs.  Deterministic seed -> reproducible. */
    for (int trial = 0; trial < 8; trial++) {
        uint8_t buf[128];
        uint32_t seed = 0x12345678u ^ (uint32_t)trial;
        for (int i = 0; i < 128; i++) {
            /* splitmix-ish: good enough to hit a broad input space. */
            seed = seed * 1664525u + 1013904223u;
            buf[i] = (uint8_t)(seed >> 24);
        }
        char label[32];
        snprintf(label, sizeof(label), "random trial %d", trial);
        (void)check_cbd2(dt, label, buf);
    }

    printf("\n===========================================\n");
    if (failed) {
        printf("%d CBD2 equivalence check(s) FAILED (%d skipped)\n",
               failed, skipped);
        return 1;
    }
    /* CTest SKIP semantics: return 77 when nothing was actually
     * exercised so the result is `Skipped`, not the silently-misleading
     * `Passed`.  CMakeLists pairs this with `SKIP_RETURN_CODE 77`. */
    if (passed == 0 && skipped > 0) {
        printf("All CBD2 equivalence checks SKIPPED "
               "(%d cases; no dispatched CBD2 on this build/CPU)\n", skipped);
        printf("===========================================\n");
        return 77;
    }
    printf("All CBD2 equivalence checks passed! (%d passed, %d skipped)\n",
           passed, skipped);
    printf("===========================================\n");
    return 0;
}
