/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_dilithium_neon.c
 * @brief ARM NEON ML-DSA (Dilithium) kernels: the transforms, the
 *        pointwise product, and the coefficient loops around them
 *
 * NEON intrinsics for ML-DSA (FIPS 204), q = 8380417, four 32-bit
 * coefficients to a register:
 *   - ama_dilithium_ntt_neon / _invntt_neon / _poly_pointwise_neon
 *   - ama_dilithium_poly_add_neon / _sub_neon / _reduce_neon / _caddq_neon
 *   - ama_dilithium_poly_chknorm_neon: the infinity-norm check
 *   - ama_dilithium_poly_power2round_neon / _decompose_neon / _use_hint_neon:
 *     FIPS 204 Algorithms 35, 36 and 40 over one polynomial
 *
 * WHY THE LOOPS ARE HERE.  As in ama_kyber_neon.c: the portable source is
 * compiled with -mgeneral-regs-only on AArch64, so nothing vectorises its
 * scalar loops, and the masks in them go through a value barrier besides.
 * Measured 2026-12-05 against the last tree without the option (gcc 13.3,
 * the Release build setup.py makes, qemu-aarch64 8.2.2 as a Neoverse-N2,
 * one instruction per translated block): ML-DSA-65 key generation, signing
 * and verification ran 4.9%, 8.6% and 4.4% more instructions; in a
 * signature the additions alone went from 37,152 to 188,664, and the
 * reductions, Decompose, the norm check and the conditional add of q from
 * some 71,000 to 322,000 together.  x86-64 has these loops in SSE2 inside
 * the portable source (AMA_DIL_ROUNDING_SSE2); this file is the same
 * arithmetic for AArch64, in instructions Arm's DIT list names.
 *
 * WHAT HOLDS THEM.  tests/c/test_ml_dsa_rounding.c runs the conditional add
 * of q, Power2Round, Decompose and UseHint on every input in [-2q, 2q] and
 * compares each with FIPS 204's definition, through whichever form the
 * dispatcher installed.  tests/c/test_dilithium_neon_equiv.c holds the
 * rest, and all of them again, to the definitions it states.  The published
 * vectors run through them under AMA_DISPATCH_ONLY=dilithium-ntt-neon and
 * through the scalar forms under every other pin (INVARIANT-45).
 *
 * AI Co-Architects: Eris + | Eden ~ | Devin * | Claude @
 */

#include "../internal/ama_string_ops.h"  /* first: no vector register holds what memcpy/memset move */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#include "ama_neon_internal.h"
#include "ama_neon_dit.h"

#define DILITHIUM_Q     8380417
#define DILITHIUM_N     256
#define DILITHIUM_D     13
#define DILITHIUM_QINV  58728449  /* q^{-1} mod 2^32 */

/* Low 32 bits of a signed 32x32 lane multiply, computed on unsigned lanes.
 *
 * GCC/Clang implement vmulq_s32 as `__a * __b` on a signed vector type
 * (arm_neon.h), so a low-half-only multiply whose product exceeds int32 — the
 * Barrett step and the Montgomery `mod 2^32` step below both do — is signed
 * integer overflow.  That is undefined behaviour that `-fsanitize=undefined`
 * aborts on (audit H15).  The unsigned multiply emits the SAME MUL instruction
 * and has defined wraparound, so the low 32 bits are bit-for-bit identical. */
static inline int32x4_t mullo_s32(int32x4_t a, int32x4_t b) {
    return vreinterpretq_s32_u32(vmulq_u32(vreinterpretq_u32_s32(a), vreinterpretq_u32_s32(b)));
}

/* There is deliberately no NEON Barrett reduction here.
 *
 * A `barrett_reduce_dil_neon` used to sit at this point, unreferenced by any
 * translation unit in the repository — `static inline` with no caller, which
 * gcc does not warn about and clang reports only under -Wunused-function in a
 * lane this file was not built in.  (A `caddq_neon` of the same shape stayed
 * until a strict clang cross-compile of this file reported it.)
 * It was also wrong: it computed `t = a >> 23; return a - t*q`, omitting the
 * `+ (1 << 22)` rounding term that `dil_reduce32` in src/c/ama_dilithium.c
 * carries.  Measured against that scalar reference over 400,000 values drawn
 * from [-5q, 5q], it disagreed on 50.0% of them and returned |result| >= q on
 * 0.1% — up to 1.004q.  A routine that can return a value at or above q is
 * not a reduction, and dead-but-plausible arithmetic is worse than none: the
 * next author to need a vector reduction here would have wired it.
 *
 * The NEON ML-DSA transforms below need no Barrett step.  They reduce through
 * the two Montgomery products of this file, exactly as the scalar and AVX2
 * ML-DSA paths do, and the canonicalisation the callers need is `dil_poly_reduce` /
 * `dil_polyveck_reduce` on the scalar side.  If a vector Barrett is ever
 * wanted, it must be written to match `dil_reduce32` and pinned by an
 * equivalence test, the way `tests/c/test_dilithium_ntt_equiv.c` pins the NTT.
 */

/* ============================================================================
 * NEON Montgomery product for Dilithium
 *
 * dil_montgomery_reduce((int64_t)a * b) on every lane:
 *
 *     lo = a * b mod 2^32             MUL
 *     t  = lo * q^-1 mod 2^32         MUL    the scalar's t
 *     hi = floor(2 * a * b / 2^32)    SQDMULH
 *     u  = floor(2 * t * q / 2^32)    SQDMULH
 *     r  = (hi - u) >> 1              SHSUB
 *
 * a * b and t * q have the same low 32 bits (that is what t is), so with
 * a * b = P * 2^32 + L and t * q = T * 2^32 + L, hi = 2P + (L >> 31) and
 * u = 2T + (L >> 31): the difference is 2 (P - T) exactly and r is
 * (a * b - t * q) >> 32, the scalar's return value, bit for bit.
 *
 * THE ONE EXCEPTION.  SQDMULH saturates when both operands are -2^31, so
 * for that pair hi is 2^31 - 1 where the formula wants 2^31, and r is one
 * less than the scalar's.  No caller forms it: one operand of every product
 * in this file is a zeta, a negated zeta, q or the constant 41978, or, in
 * the pointwise product, a coefficient sampled in [0, q) or one the forward
 * transform left: eight layers, each adding a Montgomery output under q in
 * magnitude to an input under q, so under 9q, which is under 2^27.
 * tests/c/test_dilithium_neon_equiv.c holds the product on every other
 * arrangement of the extremes and says that it leaves this one out.
 *
 * (Until 2026-12-05 this was two widening multiplies, SMULL and SMULL2,
 * for each of a * b and t * q, and three UZPs to take their halves apart:
 * nine instructions, and exact on that pair as well.)
 * ============================================================================ */
static inline int32x4_t montgomery_mul_dil_neon(int32x4_t a, int32x4_t b) {
    const int32x4_t q    = vdupq_n_s32(DILITHIUM_Q);
    const int32x4_t qinv = vdupq_n_s32(DILITHIUM_QINV);
    const int32x4_t t  = mullo_s32(mullo_s32(a, b), qinv);
    const int32x4_t hi = vqdmulhq_s32(a, b);
    const int32x4_t u  = vqdmulhq_s32(t, q);
    return vhsubq_s32(hi, u);
}

/* Additions, subtractions and the low multiply are done on unsigned lanes
 * (see mullo_s32): the same ADD, SUB and MUL, with wraparound defined. */
static inline int32x4_t add_s32(int32x4_t a, int32x4_t b) {
    return vreinterpretq_s32_u32(vaddq_u32(vreinterpretq_u32_s32(a), vreinterpretq_u32_s32(b)));
}

static inline int32x4_t sub_s32(int32x4_t a, int32x4_t b) {
    return vreinterpretq_s32_u32(vsubq_u32(vreinterpretq_u32_s32(a), vreinterpretq_u32_s32(b)));
}

/* ============================================================================
 * A vector times a constant, in Montgomery form
 *
 * montgomery_mul_dil_neon(z, b) with zq = z * q^-1 mod 2^32 computed once
 * for the constant, so that t is one multiply, b * zq, instead of two: the
 * same value (low32(z * b) * q^-1 mod 2^32), and the same hi, u and r.
 * Bit for bit the scalar's return value for every b: no zeta or negated
 * zeta is -2^31, which is what the one exception needs.
 *
 * Four instructions a product, and the transforms multiply by nothing but
 * constants.
 * ============================================================================ */
static inline int32x4_t montgomery_mul_const_dil_neon(int32x4_t b, int32x4_t z, int32x4_t zq) {
    const int32x4_t q  = vdupq_n_s32(DILITHIUM_Q);
    const int32x4_t t  = mullo_s32(b, zq);
    const int32x4_t hi = vqdmulhq_s32(b, z);
    const int32x4_t u  = vqdmulhq_s32(t, q);
    return vhsubq_s32(hi, u);
}

/* The scalar forward butterfly on four lanes:
 *     t = montgomery_reduce(zeta * b);  b = a - t;  a = a + t; */
static inline void dil_ct_butterfly(int32x4_t *a, int32x4_t *b, int32x4_t z, int32x4_t zq) {
    const int32x4_t t = montgomery_mul_const_dil_neon(*b, z, zq);
    *b = sub_s32(*a, t);
    *a = add_s32(*a, t);
}

/* The scalar inverse butterfly on four lanes, z being the NEGATED zeta:
 *     t = a;  a = t + b;  b = montgomery_reduce(z * (t - b)); */
static inline void dil_gs_butterfly(int32x4_t *a, int32x4_t *b, int32x4_t z, int32x4_t zq) {
    const int32x4_t t = *a;
    *a = add_s32(t, *b);
    *b = montgomery_mul_const_dil_neon(sub_s32(t, *b), z, zq);
}

static inline int32x4_t neg_s32(int32x4_t a) {
    return sub_s32(vdupq_n_s32(0), a);
}

/* The low and the high halves of two vectors (their 64-bit lanes): the two
 * sides of the len 2 butterflies of eight coefficients, and what puts them
 * back. */
static inline int32x4_t halves_lo_s32(int32x4_t v0, int32x4_t v1) {
    return vreinterpretq_s32_s64(vtrn1q_s64(vreinterpretq_s64_s32(v0), vreinterpretq_s64_s32(v1)));
}
static inline int32x4_t halves_hi_s32(int32x4_t v0, int32x4_t v1) {
    return vreinterpretq_s32_s64(vtrn2q_s64(vreinterpretq_s64_s32(v0), vreinterpretq_s64_s32(v1)));
}

/* ============================================================================
 * Forward NTT (NEON, 4 coefficients per vector)
 *
 * Eight layers, len 128 down to 1.  Every butterfly is the scalar one on
 * four lanes (dil_ct_butterfly), and a butterfly of one layer reads only
 * what the layer before wrote, so neither the order within a layer nor
 * whether a coefficient goes back to memory between two layers changes a
 * value: the result is the scalar result on every int32_t input the scalar
 * form is defined on.
 *
 * Four passes over the polynomial, in place.  Layers len and len/2 touch
 * the same four vectors (j, j + len/2, j + len, j + 3 len/2), so 128 with
 * 64, 32 with 16 and 8 with 4 are each done on four loaded vectors.
 * Layers 2 and 1 pair coefficients inside a vector and are done on two
 * vectors: (c0 c1 c4 c5) against (c2 c3 c6 c7), which are their 64-bit
 * lanes, then (c0 c2 c4 c6) against (c1 c3 c5 c7), which TRN1 and TRN2 make
 * of those, and ZIP1 and ZIP2 put the eight back in order.
 *
 * The zeta of block b of layer len is zetas[128 / len + b]: the scalar
 * form's pre-incremented index, written out.
 *
 * (Until 2026-12-05 the polynomial was staged in an array of 64 vectors on
 * the stack, erased with a barrier on the way out; the len 2 and len 1
 * layers were a scalar loop of 256 butterflies; and each Montgomery product
 * was the nine-instruction one.  13,229 instructions a call then; the count
 * now is in CHANGELOG, same date.  With no array of this file's staging the
 * polynomial, the barrier that erased it went with it.  What a compiler
 * spills from the registers into this function's frame is dead stack like
 * any other frame's: the entry point's wipe clears it (INVARIANT-6), and
 * tests/c/test_stack_scrub.c measures that under the dilithium-ntt-neon
 * pin.)
 * ============================================================================ */
static inline void dil_ntt_two_layers(int32_t poly[DILITHIUM_N], const int32_t zetas[256], int len) {
    const int32x4_t qinv = vdupq_n_s32(DILITHIUM_QINV);
    const int half = len / 2;
    for (int b = 0; b < DILITHIUM_N / (2 * len); b++) {
        const int32x4_t za  = vld1q_dup_s32(&zetas[128 / len + b]);
        const int32x4_t zb0 = vld1q_dup_s32(&zetas[256 / len + 2 * b]);
        const int32x4_t zb1 = vld1q_dup_s32(&zetas[256 / len + 2 * b + 1]);
        const int32x4_t zaq  = mullo_s32(za, qinv);
        const int32x4_t zb0q = mullo_s32(zb0, qinv);
        const int32x4_t zb1q = mullo_s32(zb1, qinv);
        int32_t *p = poly + 2 * len * b;
        for (int j = 0; j < half; j += 4) {
            int32x4_t v0 = vld1q_s32(p + j);
            int32x4_t v1 = vld1q_s32(p + j + half);
            int32x4_t v2 = vld1q_s32(p + j + len);
            int32x4_t v3 = vld1q_s32(p + j + len + half);
            dil_ct_butterfly(&v0, &v2, za, zaq);
            dil_ct_butterfly(&v1, &v3, za, zaq);
            dil_ct_butterfly(&v0, &v1, zb0, zb0q);
            dil_ct_butterfly(&v2, &v3, zb1, zb1q);
            vst1q_s32(p + j, v0);
            vst1q_s32(p + j + half, v1);
            vst1q_s32(p + j + len, v2);
            vst1q_s32(p + j + len + half, v3);
        }
    }
}

void ama_dilithium_ntt_neon(int32_t poly[DILITHIUM_N],
                             const int32_t zetas[256]) {
    const int32x4_t qinv = vdupq_n_s32(DILITHIUM_QINV);

    dil_ntt_two_layers(poly, zetas, 128);
    dil_ntt_two_layers(poly, zetas, 32);
    dil_ntt_two_layers(poly, zetas, 8);

    /* len 2 and len 1, eight coefficients to a step. */
    for (int g = 0; g < DILITHIUM_N / 8; g++) {
        int32_t *p = poly + 8 * g;
        const int32x4_t v0 = vld1q_s32(p);
        const int32x4_t v1 = vld1q_s32(p + 4);

        /* len 2: two blocks, one zeta to each, each on two lanes. */
        const int32x2_t zl = vld1_s32(&zetas[64 + 2 * g]);
        const int32x4_t zz = vcombine_s32(zl, zl);
        const int32x4_t z2 = vzip1q_s32(zz, zz);
        int32x4_t a = halves_lo_s32(v0, v1);
        int32x4_t b = halves_hi_s32(v0, v1);
        dil_ct_butterfly(&a, &b, z2, mullo_s32(z2, qinv));

        /* len 1: four blocks, one zeta to a lane. */
        const int32x4_t z1 = vld1q_s32(&zetas[128 + 4 * g]);
        int32x4_t c = vtrn1q_s32(a, b);
        int32x4_t d = vtrn2q_s32(a, b);
        dil_ct_butterfly(&c, &d, z1, mullo_s32(z1, qinv));

        vst1q_s32(p,     vzip1q_s32(c, d));
        vst1q_s32(p + 4, vzip2q_s32(c, d));
    }
}

/* ============================================================================
 * Inverse NTT (NEON)
 *
 * Eight layers, len 1 up to 128, then the multiplication by f = 41978
 * (2^64 / 256 mod q: the Montgomery product by it divides by 256 and leaves
 * the result in Montgomery form, as the scalar form's does).  Every butterfly is the
 * scalar one on four lanes (dil_gs_butterfly), with the scalar form's
 * negated zeta, so the result is the scalar result.
 *
 * Four passes, the forward transform's in reverse: layers 1 and 2 on two
 * vectors, 4 with 8, 16 with 32 and 64 with 128 on four, and the last pass
 * ends with the multiplication on the values it holds.
 *
 * The zeta of block b of layer len is -zetas[256 / len - 1 - b]: the scalar
 * form's pre-decremented index, which runs down from 255.
 * ============================================================================ */
static inline void dil_invntt_two_layers(int32_t poly[DILITHIUM_N], const int32_t zetas[256], int len,
                                         int last) {
    const int32x4_t qinv = vdupq_n_s32(DILITHIUM_QINV);
    const int32x4_t f  = vdupq_n_s32(41978);
    const int32x4_t fq = mullo_s32(f, qinv);
    const int half = len / 2;
    for (int b = 0; b < DILITHIUM_N / (2 * len); b++) {
        const int32x4_t zb0 = neg_s32(vld1q_dup_s32(&zetas[512 / len - 1 - 2 * b]));
        const int32x4_t zb1 = neg_s32(vld1q_dup_s32(&zetas[512 / len - 2 - 2 * b]));
        const int32x4_t za  = neg_s32(vld1q_dup_s32(&zetas[256 / len - 1 - b]));
        const int32x4_t zb0q = mullo_s32(zb0, qinv);
        const int32x4_t zb1q = mullo_s32(zb1, qinv);
        const int32x4_t zaq  = mullo_s32(za, qinv);
        int32_t *p = poly + 2 * len * b;
        for (int j = 0; j < half; j += 4) {
            int32x4_t v0 = vld1q_s32(p + j);
            int32x4_t v1 = vld1q_s32(p + j + half);
            int32x4_t v2 = vld1q_s32(p + j + len);
            int32x4_t v3 = vld1q_s32(p + j + len + half);
            dil_gs_butterfly(&v0, &v1, zb0, zb0q);
            dil_gs_butterfly(&v2, &v3, zb1, zb1q);
            dil_gs_butterfly(&v0, &v2, za, zaq);
            dil_gs_butterfly(&v1, &v3, za, zaq);
            if (last) {
                v0 = montgomery_mul_const_dil_neon(v0, f, fq);
                v1 = montgomery_mul_const_dil_neon(v1, f, fq);
                v2 = montgomery_mul_const_dil_neon(v2, f, fq);
                v3 = montgomery_mul_const_dil_neon(v3, f, fq);
            }
            vst1q_s32(p + j, v0);
            vst1q_s32(p + j + half, v1);
            vst1q_s32(p + j + len, v2);
            vst1q_s32(p + j + len + half, v3);
        }
    }
}

void ama_dilithium_invntt_neon(int32_t poly[DILITHIUM_N],
                                const int32_t zetas[256]) {
    const int32x4_t qinv = vdupq_n_s32(DILITHIUM_QINV);

    /* len 1 and len 2, eight coefficients to a step. */
    for (int g = 0; g < DILITHIUM_N / 8; g++) {
        int32_t *p = poly + 8 * g;
        const int32x4_t v0 = vld1q_s32(p);
        const int32x4_t v1 = vld1q_s32(p + 4);

        /* len 1: the four blocks take zetas[255 - 4g] down to [252 - 4g];
         * REV64 and EXT turn the four loaded upwards into that order. */
        const int32x4_t zr = vrev64q_s32(vld1q_s32(&zetas[252 - 4 * g]));
        const int32x4_t z1 = neg_s32(vextq_s32(zr, zr, 2));
        int32x4_t c = vuzp1q_s32(v0, v1);
        int32x4_t d = vuzp2q_s32(v0, v1);
        dil_gs_butterfly(&c, &d, z1, mullo_s32(z1, qinv));

        /* len 2: the two blocks take zetas[127 - 2g] and [126 - 2g]. */
        const int32x2_t zl = vrev64_s32(vld1_s32(&zetas[126 - 2 * g]));
        const int32x4_t zz = vcombine_s32(zl, zl);
        const int32x4_t z2 = neg_s32(vzip1q_s32(zz, zz));
        int32x4_t a = vtrn1q_s32(c, d);
        int32x4_t b = vtrn2q_s32(c, d);
        dil_gs_butterfly(&a, &b, z2, mullo_s32(z2, qinv));

        vst1q_s32(p,     halves_lo_s32(a, b));
        vst1q_s32(p + 4, halves_hi_s32(a, b));
    }

    dil_invntt_two_layers(poly, zetas, 8, 0);
    dil_invntt_two_layers(poly, zetas, 32, 0);
    dil_invntt_two_layers(poly, zetas, 128, 1);
}

/* ama_dilithium_poly_add_neon / ama_dilithium_poly_sub_neon were removed:
 * unwired, untested, uncalled (the header's "kept for a future dispatch-graph
 * extension" note went with them).  Removed alongside the buggy
 * power2round below rather than shipped unexercised (audit Low); git history
 * carries them for a future PR that wires and tests a NEON slot. */

/* ============================================================================
 * Polynomial pointwise multiplication (NTT domain, NEON)
 *
 * montgomery_mul_dil_neon on each four coefficients; r may be a or b.
 * ============================================================================ */
void ama_dilithium_poly_pointwise_neon(int32_t r[DILITHIUM_N],
                                        const int32_t a[DILITHIUM_N],
                                        const int32_t b[DILITHIUM_N]) {
    for (int i = 0; i < 64; i++) {
        int32x4_t va = vld1q_s32(a + i * 4);
        int32x4_t vb = vld1q_s32(b + i * 4);
        int32x4_t vr = montgomery_mul_dil_neon(va, vb);
        vst1q_s32(r + i * 4, vr);
    }
}

/* ============================================================================
 * The coefficient loops (add_s32 and sub_s32 are above the transforms).
 * ============================================================================ */

/* dil_reduce32 of src/c/ama_dilithium.c on four coefficients:
 * t = (a + 2^22) >> 23, a - t*q.  That function's header has the domain and
 * the image; this is the same computation on each lane, and is not the
 * `barrett_reduce_dil_neon` the note above buried, which had no rounding
 * term. */
static inline int32x4_t reduce32_x4(int32x4_t a) {
    const int32x4_t t = vshrq_n_s32(add_s32(a, vdupq_n_s32(1 << 22)), 23);
    return sub_s32(a, mullo_s32(t, vdupq_n_s32(DILITHIUM_Q)));
}

/* q added where the coefficient is negative: an arithmetic shift and an AND,
 * with no select for a compiler to make a branch of. */
static inline int32x4_t caddq_x4(int32x4_t a) {
    return add_s32(a, vandq_s32(vshrq_n_s32(a, 31), vdupq_n_s32(DILITHIUM_Q)));
}

static inline int32x4_t freeze_x4(int32x4_t a) {
    return caddq_x4(reduce32_x4(a));
}

/* c = a + b.  Wired via dispatch_table.dilithium_poly_add.  c may be a or b. */
void ama_dilithium_poly_add_neon(int32_t c[DILITHIUM_N],
                                 const int32_t a[DILITHIUM_N],
                                 const int32_t b[DILITHIUM_N]) {
    for (int i = 0; i < DILITHIUM_N; i += 4) {
        vst1q_s32(c + i, add_s32(vld1q_s32(a + i), vld1q_s32(b + i)));
    }
}

/* c = a - b.  Wired via dispatch_table.dilithium_poly_sub.  c may be a or b. */
void ama_dilithium_poly_sub_neon(int32_t c[DILITHIUM_N],
                                 const int32_t a[DILITHIUM_N],
                                 const int32_t b[DILITHIUM_N]) {
    for (int i = 0; i < DILITHIUM_N; i += 4) {
        vst1q_s32(c + i, sub_s32(vld1q_s32(a + i), vld1q_s32(b + i)));
    }
}

/* dil_reduce32 of every coefficient.  Wired via
 * dispatch_table.dilithium_poly_reduce. */
void ama_dilithium_poly_reduce_neon(int32_t a[DILITHIUM_N]) {
    for (int i = 0; i < DILITHIUM_N; i += 4) {
        vst1q_s32(a + i, reduce32_x4(vld1q_s32(a + i)));
    }
}

/* q added to every negative coefficient.  Wired via
 * dispatch_table.dilithium_poly_caddq. */
void ama_dilithium_poly_caddq_neon(int32_t a[DILITHIUM_N]) {
    for (int i = 0; i < DILITHIUM_N; i += 4) {
        vst1q_s32(a + i, caddq_x4(vld1q_s32(a + i)));
    }
}

/* 1 if any |a[i]| >= bound, else 0, for 0 < bound <= (q-1)/8 and
 * coefficients a reduction has left in (-q, q).  Wired via
 * dispatch_table.dilithium_poly_chknorm.
 *
 * Every coefficient is read and the verdicts are ORed: where the first one
 * out of range sits is a function of the private key (dil_poly_chknorm in
 * src/c/ama_dilithium.c).  bound - 1 - |a| is negative exactly when
 * |a| >= bound, and its sign bit is the verdict.  The four lanes are folded
 * with EXT and the result leaves the SIMD file by UMOV, which the DIT list
 * names (FMOV, which the across-lanes reductions return through, it does
 * not). */
int ama_dilithium_poly_chknorm_neon(const int32_t a[DILITHIUM_N], int32_t bound) {
    const uint32x4_t limit = vdupq_n_u32((uint32_t)bound - 1u);
    uint32x4_t bad = vdupq_n_u32(0);

    for (int i = 0; i < DILITHIUM_N; i += 4) {
        const uint32x4_t magnitude = vreinterpretq_u32_s32(vabsq_s32(vld1q_s32(a + i)));
        bad = vorrq_u32(bad, vsubq_u32(limit, magnitude));
    }
    bad = vorrq_u32(bad, vextq_u32(bad, bad, 2));
    bad = vorrq_u32(bad, vextq_u32(bad, bad, 1));
    return (int)(ama_neon_lane0_u32(bad) >> 31);
}

/* FIPS 204 Algorithm 35 over one polynomial: a = a1*2^d + a0 with a0 in
 * (-2^(d-1), 2^(d-1)].  Wired via dispatch_table.dilithium_poly_power2round.
 * a1 and a0 may each be a: every coefficient of a group is read before
 * either result for it is written.
 *
 * With f the residue in [0, q), t = f + 2^(d-1) - 1 is not negative, so the
 * high part is t >> d and the low part, f - (high << d), is
 * (t mod 2^d) - (2^(d-1) - 1). */
void ama_dilithium_poly_power2round_neon(int32_t a1[DILITHIUM_N], int32_t a0[DILITHIUM_N],
                                         const int32_t a[DILITHIUM_N]) {
    const int32x4_t half = vdupq_n_s32((1 << (DILITHIUM_D - 1)) - 1);
    const int32x4_t mask = vdupq_n_s32((1 << DILITHIUM_D) - 1);

    for (int i = 0; i < DILITHIUM_N; i += 4) {
        const int32x4_t t = add_s32(freeze_x4(vld1q_s32(a + i)), half);
        vst1q_s32(a0 + i, sub_s32(vandq_s32(t, mask), half));
        vst1q_s32(a1 + i, vshrq_n_s32(t, DILITHIUM_D));
    }
}

/* FIPS 204 Algorithm 36 on four coefficients: the high parts returned, the
 * low parts in *lo.  `wide` says which gamma2 the set has -- (q-1)/32, or
 * (q-1)/88 -- a public parameter of the set, so the two forms are a branch
 * on public data, the same in every group of a call.  The constants are the
 * reference implementation's fixed-point reciprocals, as in dil_decompose. */
static inline int32x4_t decompose_x4(int32x4_t a, int32x4_t *lo, int wide) {
    const int32x4_t f = freeze_x4(a);
    /* f is in [0, q), so this is at most (q + 126) >> 7 = 65472. */
    int32x4_t hi = vshrq_n_s32(add_s32(f, vdupq_n_s32(127)), 7);
    int32x4_t l;

    if (wide) {
        hi = vshrq_n_s32(add_s32(mullo_s32(hi, vdupq_n_s32(1025)), vdupq_n_s32(1 << 21)), 22);
        hi = vandq_s32(hi, vdupq_n_s32(15));
        l = mullo_s32(hi, vdupq_n_s32((DILITHIUM_Q - 1) / 16));
    } else {
        hi = vshrq_n_s32(add_s32(mullo_s32(hi, vdupq_n_s32(11275)), vdupq_n_s32(1 << 23)), 24);
        /* clamp 44 back to 0: keep hi where it is not above 43 */
        hi = vbicq_s32(hi, vreinterpretq_s32_u32(vcgtq_s32(hi, vdupq_n_s32(43))));
        l = mullo_s32(hi, vdupq_n_s32((DILITHIUM_Q - 1) / 44));
    }
    l = sub_s32(f, l);
    /* centre: the representative above (q-1)/2 is the one q below it */
    l = sub_s32(l, vandq_s32(vreinterpretq_s32_u32(vcgtq_s32(l, vdupq_n_s32((DILITHIUM_Q - 1) / 2))),
                             vdupq_n_s32(DILITHIUM_Q)));
    *lo = l;
    return hi;
}

/* FIPS 204 Algorithm 36 over one polynomial, for gamma2 = (q-1)/32 or
 * (q-1)/88.  Wired via dispatch_table.dilithium_poly_decompose.  a1 and a0
 * may each be a.  In signing the argument is w = A*y, secret on every
 * attempt: the clamp and the centring are compares and ANDs on whole
 * vectors. */
void ama_dilithium_poly_decompose_neon(int32_t a1[DILITHIUM_N], int32_t a0[DILITHIUM_N],
                                       const int32_t a[DILITHIUM_N], int32_t gamma2) {
    const int wide = (gamma2 == (DILITHIUM_Q - 1) / 32);

    for (int i = 0; i < DILITHIUM_N; i += 4) {
        int32x4_t lo;
        const int32x4_t hi = decompose_x4(vld1q_s32(a + i), &lo, wide);
        vst1q_s32(a0 + i, lo);
        vst1q_s32(a1 + i, hi);
    }
}

/* FIPS 204 Algorithm 40 over one polynomial; flags[i] is 1 where the
 * signature's hint names coefficient i and 0 elsewhere.  Wired via
 * dispatch_table.dilithium_poly_use_hint.  w may be v.  Verification only:
 * every operand is public.
 *
 * Sixteen flag octets become sixteen 32-bit lanes by two interleaves with
 * zero, then 0 or all-ones.  The high part moves by +1 where the low part is
 * positive and -1 elsewhere, modulo the number of high parts: 16 (a mask)
 * for gamma2 = (q-1)/32, 44 for (q-1)/88, where -1 becomes 43 and 44
 * becomes 0. */
void ama_dilithium_poly_use_hint_neon(int32_t w[DILITHIUM_N], const int32_t v[DILITHIUM_N],
                                      const uint8_t flags[DILITHIUM_N], int32_t gamma2) {
    const int wide = (gamma2 == (DILITHIUM_Q - 1) / 32);
    const uint8x16_t zero8 = vdupq_n_u8(0);
    const uint16x8_t zero16 = vdupq_n_u16(0);
    const int32x4_t zero = vdupq_n_s32(0);

    for (int i = 0; i < DILITHIUM_N; i += 16) {
        const uint8x16_t f = vld1q_u8(flags + i);
        const uint16x8_t f16[2] = {vreinterpretq_u16_u8(vzip1q_u8(f, zero8)),
                                   vreinterpretq_u16_u8(vzip2q_u8(f, zero8))};
        for (int g = 0; g < 4; g++) {
            const uint16x8_t half = f16[g >> 1];
            const int32x4_t flag = vreinterpretq_s32_u16((g & 1) == 0 ? vzip1q_u16(half, zero16)
                                                                      : vzip2q_u16(half, zero16));
            const int32x4_t hinted = sub_s32(zero, flag);
            int32x4_t lo, hi, step;

            hi = decompose_x4(vld1q_s32(v + i + 4 * g), &lo, wide);
            step = sub_s32(vandq_s32(vreinterpretq_s32_u32(vcgtq_s32(lo, zero)), vdupq_n_s32(2)),
                           vdupq_n_s32(1));
            hi = add_s32(hi, vandq_s32(step, hinted));
            if (wide) {
                hi = vandq_s32(hi, vdupq_n_s32(15));
            } else {
                hi = add_s32(hi, vandq_s32(vshrq_n_s32(hi, 31), vdupq_n_s32(44)));
                hi = sub_s32(hi, vandq_s32(vreinterpretq_s32_u32(vcgtq_s32(hi, vdupq_n_s32(43))),
                                           vdupq_n_s32(44)));
            }
            vst1q_s32(w + i + 4 * g, hi);
        }
    }
}

#else
typedef int ama_dilithium_neon_not_available;
#endif /* __aarch64__ */
