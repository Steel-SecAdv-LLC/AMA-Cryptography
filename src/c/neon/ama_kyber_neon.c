/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_kyber_neon.c
 * @brief ARM NEON ML-KEM (Kyber) kernels: the two transforms and the
 *        coefficient loops around them
 *
 * Hand-written ARM NEON intrinsics for ML-KEM (FIPS 203):
 *   - ama_kyber_ntt_neon / ama_kyber_invntt_neon: every layer's butterflies
 *     8 coefficients at once, with Montgomery and Barrett reduction across
 *     128-bit NEON vectors; the two layers whose butterflies pair
 *     coefficients inside one vector (len 4 and 2) are done on two vectors
 *     de-interleaved into the pairs' two sides
 *   - ama_kyber_poly_pointwise_neon: the base multiplication, eight
 *     degree-one products to a step
 *   - ama_kyber_poly_add_neon / _sub_neon / _reduce_neon / _tomont_neon /
 *     _normalize_neon: the whole-polynomial loops
 *   - ama_kyber_cbd2_neon: the eta = 2 centred binomial sampler
 *
 * WHY THE LOOPS ARE HERE.  The portable ML-KEM source compiles with
 * -mgeneral-regs-only on AArch64 (CMakeLists.txt: without it gcc moved
 * secret words between the general and SIMD files with FMOV, which Arm's
 * DIT list does not name).  Until that option, gcc's vectoriser made NEON
 * of the scalar loops in src/c/ama_kyber.c, and the dispatch table left
 * their slots NULL on this tier because of it; with the option there is no
 * vectoriser to do so, and nothing replaced it.  Measured 2026-12-05 (gcc
 * 13.3, the Release build setup.py makes, one instruction per translated
 * block under qemu-aarch64 8.2.2 as a Neoverse-N2, against the last tree
 * without the option): ML-KEM-1024 key generation, encapsulation and
 * decapsulation ran 16.9%, 14.7% and 15.0% more instructions, the base
 * multiplication three times its own (39,252 to 119,200 a key generation),
 * and the hosted Neoverse-N2 runner's throughput for the first two fell
 * 10.3%.  These kernels are that arithmetic written out, in instructions
 * the DIT list names, cleared at exit like every other kernel here
 * (AMA_SIMD_CLEAR_REGS).
 *
 * WHAT HOLDS THEM.  Each computes what the scalar form in src/c/ama_kyber.c
 * computes, coefficient for coefficient; tests/c/test_kyber_neon_equiv.c
 * says on which inputs and against what.  The published vectors run through
 * them under AMA_DISPATCH_ONLY=kyber-ntt-neon and through the scalar forms
 * under every other pin (INVARIANT-45).
 *
 * Kyber uses q = 3329, 16-bit coefficients => 8 per NEON register.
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

#define KYBER_Q       3329
#define KYBER_N       256
#define KYBER_QINV    62209

/* Barrett constant: floor(2^26 / q) + 1 */
#define KYBER_BARRETT_V  20159

/* Low 16 bits of a signed 16x16 lane multiply, computed on unsigned lanes.
 *
 * GCC/Clang implement vmulq_s16 as `__a * __b` on a signed vector type
 * (arm_neon.h), so a low-half-only multiply whose product exceeds int16 — every
 * Montgomery and Barrett step below does, by design — is signed integer
 * overflow.  That is undefined behaviour: `-fsanitize=undefined` aborts on it
 * ("cannot be represented in type 'short int'", audit H15).  The unsigned
 * multiply emits the SAME MUL instruction and has defined wraparound, so the
 * low-half result is bit-for-bit identical while the UB is gone. */
static inline int16x8_t mullo_s16(int16x8_t a, int16x8_t b) {
    return vreinterpretq_s16_u16(vmulq_u16(vreinterpretq_u16_s16(a), vreinterpretq_u16_s16(b)));
}

/* Additions and subtractions are done on unsigned lanes: the instruction is
 * the same ADD or SUB, and wraparound is defined (arm_neon.h writes the
 * signed forms as `a + b` on a signed vector type; see mullo_s16).  The
 * scalar forms wrap the same way, by conversion to int16_t. */
static inline int16x8_t add_s16(int16x8_t a, int16x8_t b) {
    return vreinterpretq_s16_u16(vaddq_u16(vreinterpretq_u16_s16(a), vreinterpretq_u16_s16(b)));
}

static inline int16x8_t sub_s16(int16x8_t a, int16x8_t b) {
    return vreinterpretq_s16_u16(vsubq_u16(vreinterpretq_u16_s16(a), vreinterpretq_u16_s16(b)));
}

/* ============================================================================
 * NEON Barrett reduction for Kyber (q = 3329)
 *
 * Uses the NEON equivalent of the pqcrystals Barrett approach:
 *   t = (a * v) >> 26
 * computed as vqdmulhq_s16(a, v) >> 11.
 *
 * vqdmulhq_s16 computes 2*high16(a*v), i.e. (a*v) >> 15 (doubled high).
 * An additional arithmetic right shift by 11 gives total >> 26.
 *
 * The previous vqrdmulhq_s16 computed round(a*v/2^15) which only
 * shifts by 15, giving wildly wrong Barrett reduction results.
 * ============================================================================ */
static inline int16x8_t barrett_reduce_neon(int16x8_t a) {
    const int16x8_t v = vdupq_n_s16(KYBER_BARRETT_V);
    const uint16x8_t q = vdupq_n_u16(KYBER_Q);

    /* t = (a * v) >> 26
     * vqdmulhq gives 2 * high16(a*v) = (a*v) >> 15
     * then >> 11 more => total >> 26 */
    int16x8_t t = vqdmulhq_s16(a, v);   /* (a*v) >> 15 */
    t = vshrq_n_s16(t, 11);             /* >> 11 more => total >> 26 */
    /* a - t*q, as one multiply-subtract on unsigned lanes.  Below -29961
     * the quotient is -10 and t*q is -33290, which sixteen bits hold as
     * 32246: the difference is the right residue modulo 2^16 and no int16.
     * Written as vsubq_s16 of a low product that was signed overflow on a
     * vector type (see mullo_s16; gcc 15.2's UBSan aborts on it), and
     * tests/c/test_kyber_neon_equiv.c feeds the whole int16 range. */
    return vreinterpretq_s16_u16(
        vmlsq_u16(vreinterpretq_u16_s16(a), vreinterpretq_u16_s16(t), q));
}

/* ============================================================================
 * NEON Montgomery multiplication for Kyber
 *
 * Computes a * b * R^{-1} mod q where R = 2^16.
 *
 * The NEON ISA lacks a direct "high 16 bits of 16x16 multiply" intrinsic
 * like AVX2's _mm256_mulhi_epi16.  Instead we use:
 *   lo = mullo_s16(a, b)           -- low 16 bits of a*b (unsigned lanes, no UB)
 *   hi = vqdmulhq_s16(a, b)         -- 2 * high16(a*b), saturated
 *   t  = mullo_s16(lo, qinv)       -- t = lo * qinv mod 2^16
 *   u  = vqdmulhq_s16(t, q)         -- 2 * high16(t*q)
 *   result = vhsubq_s16(hi, u)      -- (hi - u) >> 1
 *
 * This correctly handles products that exceed 16 bits (up to ~11M for
 * Kyber zetas * coefficients), matching the AVX2/generic paths.
 *
 * Previous buggy code used vmulq_s16 alone which only returns the low
 * 16 bits -- silently truncating results and producing wrong NTT output.
 * ============================================================================ */
static inline int16x8_t montgomery_mul_neon(int16x8_t a, int16x8_t b) {
    const int16x8_t q    = vdupq_n_s16(KYBER_Q);
    const int16x8_t qinv = vdupq_n_s16((int16_t)KYBER_QINV);

    int16x8_t lo = mullo_s16(a, b);           /* low 16 bits of a*b */
    int16x8_t hi = vqdmulhq_s16(a, b);        /* 2 * high16(a*b) */
    int16x8_t t  = mullo_s16(lo, qinv);       /* t = lo * qinv mod 2^16 */
    int16x8_t u  = vqdmulhq_s16(t, q);        /* u = 2 * high16(t*q) */
    return vhsubq_s16(hi, u);                  /* (hi - u) >> 1 */
}

/* A vector times a constant, in Montgomery form: montgomery_reduce((int32_t)z
 * * b) on every lane, with zq = z * q^-1 mod 2^16 computed once for the
 * constant.  Bit for bit what montgomery_mul_neon(z, b) returns -- its
 * `lo * qinv` is b * (z * qinv) mod 2^16 -- with one multiply fewer, which
 * is every butterfly of both transforms.  SQDMULH saturates only for two
 * operands of -32768; no zeta, and not q, is that. */
static inline int16x8_t montgomery_mul_const_neon(int16x8_t b, int16x8_t z, int16x8_t zq) {
    const int16x8_t q = vdupq_n_s16(KYBER_Q);
    const int16x8_t t  = mullo_s16(b, zq);     /* (b * z * qinv) mod 2^16 */
    const int16x8_t hi = vqdmulhq_s16(b, z);   /* floor(2 * b * z / 2^16) */
    const int16x8_t u  = vqdmulhq_s16(t, q);   /* floor(2 * t * q / 2^16) */
    return vhsubq_s16(hi, u);                  /* (hi - u) >> 1 */
}

/* The two sides of the butterflies of a layer whose pairs sit inside one
 * vector, gathered from two vectors (16 coefficients), and put back.
 *
 * len 4: a vector is one block, its low half the a side and its high half
 * the b side.  As two 64-bit lanes each, TRN1 takes both low halves and
 * TRN2 both high halves, and the same two instructions on (a', b') put them
 * back.
 *
 * len 2: a vector is two blocks, (c0 c1 | c2 c3) and (c4 c5 | c6 c7).  As
 * four 32-bit lanes each, UZP1 takes the even lanes of both vectors (the a
 * sides) and UZP2 the odd ones, and ZIP1 / ZIP2 on (a', b') put them back.
 * Between the len 4 and len 2 layers no vector is rebuilt: TRN1 / TRN2 on
 * the 32-bit lanes of one layer's two sides are the other layer's. */
static inline int16x8_t halves_lo(int16x8_t v0, int16x8_t v1) {
    return vreinterpretq_s16_s64(vtrn1q_s64(vreinterpretq_s64_s16(v0), vreinterpretq_s64_s16(v1)));
}
static inline int16x8_t halves_hi(int16x8_t v0, int16x8_t v1) {
    return vreinterpretq_s16_s64(vtrn2q_s64(vreinterpretq_s64_s16(v0), vreinterpretq_s64_s16(v1)));
}
static inline int16x8_t pairs_even(int16x8_t v0, int16x8_t v1) {
    return vreinterpretq_s16_s32(vuzp1q_s32(vreinterpretq_s32_s16(v0), vreinterpretq_s32_s16(v1)));
}
static inline int16x8_t pairs_odd(int16x8_t v0, int16x8_t v1) {
    return vreinterpretq_s16_s32(vuzp2q_s32(vreinterpretq_s32_s16(v0), vreinterpretq_s32_s16(v1)));
}
static inline int16x8_t pairs_zip_lo(int16x8_t a, int16x8_t b) {
    return vreinterpretq_s16_s32(vzip1q_s32(vreinterpretq_s32_s16(a), vreinterpretq_s32_s16(b)));
}
static inline int16x8_t pairs_zip_hi(int16x8_t a, int16x8_t b) {
    return vreinterpretq_s16_s32(vzip2q_s32(vreinterpretq_s32_s16(a), vreinterpretq_s32_s16(b)));
}

static inline int16x8_t pairs_trn_lo(int16x8_t a, int16x8_t b) {
    return vreinterpretq_s16_s32(vtrn1q_s32(vreinterpretq_s32_s16(a), vreinterpretq_s32_s16(b)));
}
static inline int16x8_t pairs_trn_hi(int16x8_t a, int16x8_t b) {
    return vreinterpretq_s16_s32(vtrn2q_s32(vreinterpretq_s32_s16(a), vreinterpretq_s32_s16(b)));
}

/* The scalar forward butterfly on eight lanes:
 *     t = montgomery_reduce(zeta * b);  b = a - t;  a = a + t; */
static inline void ct_butterfly(int16x8_t *a, int16x8_t *b, int16x8_t z, int16x8_t zq) {
    const int16x8_t t = montgomery_mul_const_neon(*b, z, zq);
    *b = sub_s16(*a, t);
    *a = add_s16(*a, t);
}

/* The scalar inverse butterfly on eight lanes:
 *     t = a;  a = barrett_reduce(t + b);  b = montgomery_reduce(zeta * (b - t));
 * with the difference in 16 bits (montgomery_mul_diff_neon says where that
 * is the scalar's 32-bit difference and where it is not). */
static inline void gs_butterfly(int16x8_t *a, int16x8_t *b, int16x8_t z, int16x8_t zq) {
    const int16x8_t t = *a;
    *a = barrett_reduce_neon(add_s16(t, *b));
    *b = montgomery_mul_const_neon(sub_s16(*b, t), z, zq);
}

/* ============================================================================
 * Forward NTT (Cooley-Tukey butterflies, 256 coefficients)
 *
 * Seven layers, len 128 down to 2, then the Barrett sweep the scalar form
 * ends with.  Every butterfly is the scalar one on eight lanes
 * (ct_butterfly), and a butterfly of one layer reads only what the layer
 * before wrote, so the order they are taken in within a layer, and whether
 * a coefficient goes back to memory between two layers, changes no value:
 * the result is the scalar result on every int16_t input.
 *
 * The layers are taken in three passes over the polynomial instead of
 * seven.  Layers len and len/2 touch the same four vectors (j, j + len/2,
 * j + len, j + 3 len/2), so 128 with 64 and 32 with 16 are done on four
 * loaded vectors each; layers 8, 4 and 2 all stay inside 16 coefficients
 * and are done on two, de-interleaved between layers (see halves_lo), with
 * the sweep applied to the values on their way to memory.
 *
 * The zeta of block b of layer len is zetas[128 / len + b]: the scalar
 * form's running index, written out.
 *
 * (Until 2026-12-05 this was seven passes, the len 4 and len 2 layers as a
 * scalar loop of 256 butterflies and each Montgomery product five
 * instructions; see CHANGELOG, same date, for the counts before and after.)
 * ============================================================================ */
static inline void kyber_ntt_two_layers(int16_t poly[KYBER_N], const int16_t zetas[128], int len) {
    const int16x8_t qinv = vdupq_n_s16((int16_t)KYBER_QINV);
    const int half = len / 2;
    for (int b = 0; b < KYBER_N / (2 * len); b++) {
        const int16x8_t za  = vld1q_dup_s16(&zetas[128 / len + b]);
        const int16x8_t zb0 = vld1q_dup_s16(&zetas[256 / len + 2 * b]);
        const int16x8_t zb1 = vld1q_dup_s16(&zetas[256 / len + 2 * b + 1]);
        const int16x8_t zaq = mullo_s16(za, qinv);
        const int16x8_t zb0q = mullo_s16(zb0, qinv);
        const int16x8_t zb1q = mullo_s16(zb1, qinv);
        int16_t *p = poly + 2 * len * b;
        for (int j = 0; j < half; j += 8) {
            int16x8_t v0 = vld1q_s16(p + j);
            int16x8_t v1 = vld1q_s16(p + j + half);
            int16x8_t v2 = vld1q_s16(p + j + len);
            int16x8_t v3 = vld1q_s16(p + j + len + half);
            ct_butterfly(&v0, &v2, za, zaq);
            ct_butterfly(&v1, &v3, za, zaq);
            ct_butterfly(&v0, &v1, zb0, zb0q);
            ct_butterfly(&v2, &v3, zb1, zb1q);
            vst1q_s16(p + j, v0);
            vst1q_s16(p + j + half, v1);
            vst1q_s16(p + j + len, v2);
            vst1q_s16(p + j + len + half, v3);
        }
    }
}

void ama_kyber_ntt_neon(int16_t poly[KYBER_N], const int16_t zetas[128]) {
    const int16x8_t qinv = vdupq_n_s16((int16_t)KYBER_QINV);

    kyber_ntt_two_layers(poly, zetas, 128);
    kyber_ntt_two_layers(poly, zetas, 32);

    /* len 8, 4 and 2, sixteen coefficients to a step, and the sweep. */
    for (int g = 0; g < KYBER_N / 16; g++) {
        int16_t *p = poly + 16 * g;
        int16x8_t v0 = vld1q_s16(p);
        int16x8_t v1 = vld1q_s16(p + 8);

        /* len 8: the two vectors are the block's two sides. */
        const int16x8_t z8 = vld1q_dup_s16(&zetas[16 + g]);
        ct_butterfly(&v0, &v1, z8, mullo_s16(z8, qinv));

        /* len 4: each vector is a block; one zeta to each. */
        const int16x8_t z4 = vcombine_s16(vld1_dup_s16(&zetas[32 + 2 * g]),
                                          vld1_dup_s16(&zetas[33 + 2 * g]));
        int16x8_t a = halves_lo(v0, v1);
        int16x8_t b = halves_hi(v0, v1);
        ct_butterfly(&a, &b, z4, mullo_s16(z4, qinv));

        /* len 2: each vector was two blocks; four zetas, each on two lanes.
         * (a, b) hold (c0..3 c8..11, c4..7 c12..15): as pairs of
         * coefficients, TRN1 takes the first pair of every block and TRN2
         * the second, in block order. */
        const int16x4_t zl = vld1_s16(&zetas[64 + 4 * g]);
        const int16x8_t z2 = vcombine_s16(vzip1_s16(zl, zl), vzip2_s16(zl, zl));
        int16x8_t c = pairs_trn_lo(a, b);
        int16x8_t d = pairs_trn_hi(a, b);
        ct_butterfly(&c, &d, z2, mullo_s16(z2, qinv));

        c = barrett_reduce_neon(c);
        d = barrett_reduce_neon(d);
        vst1q_s16(p,     pairs_zip_lo(c, d));
        vst1q_s16(p + 8, pairs_zip_hi(c, d));
    }
}

/* montgomery_reduce(zeta * (b - a)) with the difference taken in 32 bits, as
 * the scalar form takes it: the first layer of the inverse transform reads
 * the caller's coefficients, and for two of them more than 32767 apart a
 * 16-bit subtraction would wrap where `(int32_t)zeta * (c[j + len] - t)`
 * does not.  What that layer leaves is a Barrett output in [0, q] or a
 * Montgomery output of magnitude under q + q/2 (a product under 2^16 * q,
 * divided by 2^16, give or take half of q), so no later difference comes
 * near 2^15 and every later layer uses the 16-bit form.
 *
 * The widening (SSUBL, SSHLL), the 32-bit product (|zeta| < q and a 17-bit
 * difference: under 2^29), and the reduction of each 32-bit lane to 16
 * (XTN, MUL, SMULL, SUB, SHRN) are the scalar formula's own steps. */
static inline int16x8_t montgomery_mul_diff_neon(int16x8_t b, int16x8_t a, int16x8_t z) {
    const int16x8_t qinv = vdupq_n_s16((int16_t)KYBER_QINV);
    const int16x4_t q4   = vdup_n_s16(KYBER_Q);
    const int16x8_t q8   = vdupq_n_s16(KYBER_Q);
    const uint32x4_t p_lo = vmulq_u32(vreinterpretq_u32_s32(vsubl_s16(vget_low_s16(b), vget_low_s16(a))),
                                      vreinterpretq_u32_s32(vmovl_s16(vget_low_s16(z))));
    const uint32x4_t p_hi = vmulq_u32(vreinterpretq_u32_s32(vsubl_high_s16(b, a)),
                                      vreinterpretq_u32_s32(vmovl_high_s16(z)));
    const int16x8_t u = mullo_s16(
        vcombine_s16(vmovn_s32(vreinterpretq_s32_u32(p_lo)), vmovn_s32(vreinterpretq_s32_u32(p_hi))),
        qinv);
    const uint32x4_t r_lo = vsubq_u32(p_lo, vreinterpretq_u32_s32(vmull_s16(vget_low_s16(u), q4)));
    const uint32x4_t r_hi = vsubq_u32(p_hi, vreinterpretq_u32_s32(vmull_high_s16(u, q8)));
    return vcombine_s16(vshrn_n_s32(vreinterpretq_s32_u32(r_lo), 16),
                        vshrn_n_s32(vreinterpretq_s32_u32(r_hi), 16));
}

/* ============================================================================
 * Inverse NTT (Gentleman-Sande butterflies, NEON)
 *
 * Seven layers, len 2 up to 128, then the multiplication by f = 1441
 * (128^-1 mod q, in Montgomery form) and the Barrett sweep.  Every butterfly
 * is the scalar one on eight lanes (gs_butterfly; the first layer's is
 * written apart, for the reason montgomery_mul_diff_neon gives), so the
 * result is the scalar result on every int16_t input.
 *
 * Three passes, the forward transform's in reverse: layers 2, 4 and 8 on
 * two vectors, 16 with 32 and 64 with 128 on four, and the last pass ends
 * with the multiplication and the sweep on the values it holds.
 *
 * The zeta of block b of layer len is zetas[256 / len - 1 - b]: the scalar
 * form's index, which runs down from 127.
 * ============================================================================ */
static inline void kyber_invntt_two_layers(int16_t poly[KYBER_N], const int16_t zetas[128], int len,
                                           int last) {
    const int16x8_t qinv = vdupq_n_s16((int16_t)KYBER_QINV);
    const int16x8_t f  = vdupq_n_s16(1441);
    const int16x8_t fq = mullo_s16(f, qinv);
    const int half = len / 2;
    for (int b = 0; b < KYBER_N / (2 * len); b++) {
        const int16x8_t zb0 = vld1q_dup_s16(&zetas[512 / len - 1 - 2 * b]);
        const int16x8_t zb1 = vld1q_dup_s16(&zetas[512 / len - 2 - 2 * b]);
        const int16x8_t za  = vld1q_dup_s16(&zetas[256 / len - 1 - b]);
        const int16x8_t zb0q = mullo_s16(zb0, qinv);
        const int16x8_t zb1q = mullo_s16(zb1, qinv);
        const int16x8_t zaq = mullo_s16(za, qinv);
        int16_t *p = poly + 2 * len * b;
        for (int j = 0; j < half; j += 8) {
            int16x8_t v0 = vld1q_s16(p + j);
            int16x8_t v1 = vld1q_s16(p + j + half);
            int16x8_t v2 = vld1q_s16(p + j + len);
            int16x8_t v3 = vld1q_s16(p + j + len + half);
            gs_butterfly(&v0, &v1, zb0, zb0q);
            gs_butterfly(&v2, &v3, zb1, zb1q);
            gs_butterfly(&v0, &v2, za, zaq);
            gs_butterfly(&v1, &v3, za, zaq);
            if (last) {
                v0 = barrett_reduce_neon(montgomery_mul_const_neon(v0, f, fq));
                v1 = barrett_reduce_neon(montgomery_mul_const_neon(v1, f, fq));
                v2 = barrett_reduce_neon(montgomery_mul_const_neon(v2, f, fq));
                v3 = barrett_reduce_neon(montgomery_mul_const_neon(v3, f, fq));
            }
            vst1q_s16(p + j, v0);
            vst1q_s16(p + j + half, v1);
            vst1q_s16(p + j + len, v2);
            vst1q_s16(p + j + len + half, v3);
        }
    }
}

void ama_kyber_invntt_neon(int16_t poly[KYBER_N], const int16_t zetas[128]) {
    const int16x8_t qinv = vdupq_n_s16((int16_t)KYBER_QINV);

    /* len 2, 4 and 8, sixteen coefficients to a step. */
    for (int g = 0; g < KYBER_N / 16; g++) {
        int16_t *p = poly + 16 * g;
        const int16x8_t v0 = vld1q_s16(p);
        const int16x8_t v1 = vld1q_s16(p + 8);

        /* len 2: the four blocks take zetas[127 - 4g] down to [124 - 4g]. */
        const int16x4_t zl = vrev64_s16(vld1_s16(&zetas[124 - 4 * g]));
        const int16x8_t z2 = vcombine_s16(vzip1_s16(zl, zl), vzip2_s16(zl, zl));
        int16x8_t c = pairs_even(v0, v1);
        int16x8_t d = pairs_odd(v0, v1);
        const int16x8_t s = barrett_reduce_neon(add_s16(c, d));
        d = montgomery_mul_diff_neon(d, c, z2);

        /* len 4: (s, d) hold the first and second pair of every block; as
         * pairs, TRN1 and TRN2 give (c0..3 c8..11, c4..7 c12..15). */
        const int16x8_t z4 = vcombine_s16(vld1_dup_s16(&zetas[63 - 2 * g]),
                                          vld1_dup_s16(&zetas[62 - 2 * g]));
        int16x8_t a = pairs_trn_lo(s, d);
        int16x8_t b = pairs_trn_hi(s, d);
        gs_butterfly(&a, &b, z4, mullo_s16(z4, qinv));

        /* len 8: back to the two vectors, which are the block's two sides. */
        const int16x8_t z8 = vld1q_dup_s16(&zetas[31 - g]);
        int16x8_t w0 = halves_lo(a, b);
        int16x8_t w1 = halves_hi(a, b);
        gs_butterfly(&w0, &w1, z8, mullo_s16(z8, qinv));

        vst1q_s16(p,     w0);
        vst1q_s16(p + 8, w1);
    }

    kyber_invntt_two_layers(poly, zetas, 32, 0);
    kyber_invntt_two_layers(poly, zetas, 128, 1);
}

/* ============================================================================
 * The coefficient loops (add_s16 and sub_s16 are above the transforms).
 * ============================================================================ */

/* r = a + b.  Wired via dispatch_table.kyber_poly_add.  r may be a or b. */
void ama_kyber_poly_add_neon(int16_t r[KYBER_N],
                             const int16_t a[KYBER_N],
                             const int16_t b[KYBER_N]) {
    for (int i = 0; i < KYBER_N; i += 8) {
        vst1q_s16(r + i, add_s16(vld1q_s16(a + i), vld1q_s16(b + i)));
    }
}

/* r = a - b.  Wired via dispatch_table.kyber_poly_sub.  r may be a or b. */
void ama_kyber_poly_sub_neon(int16_t r[KYBER_N],
                             const int16_t a[KYBER_N],
                             const int16_t b[KYBER_N]) {
    for (int i = 0; i < KYBER_N; i += 8) {
        vst1q_s16(r + i, sub_s16(vld1q_s16(a + i), vld1q_s16(b + i)));
    }
}

/* Barrett reduction of every coefficient, to [0, q].  Wired via
 * dispatch_table.kyber_poly_reduce.  barrett_reduce_neon is the scalar
 * barrett_reduce of src/c/ama_kyber.c on every int16_t: SQDMULH by v then an arithmetic
 * shift by 11 is floor(a*v / 2^26), and it saturates only for two operands
 * of -32768, which v is not. */
void ama_kyber_poly_reduce_neon(int16_t poly[KYBER_N]) {
    for (int i = 0; i < KYBER_N; i += 8) {
        vst1q_s16(poly + i, barrett_reduce_neon(vld1q_s16(poly + i)));
    }
}

/* Every coefficient times R = 2^16 mod q: montgomery_reduce(1353 * c), 1353
 * being R^2 mod q.  Wired via dispatch_table.kyber_poly_tomont. */
void ama_kyber_poly_tomont_neon(int16_t poly[KYBER_N]) {
    const int16x8_t f  = vdupq_n_s16(1353);
    const int16x8_t fq = mullo_s16(f, vdupq_n_s16((int16_t)KYBER_QINV));
    for (int i = 0; i < KYBER_N; i += 8) {
        vst1q_s16(poly + i, montgomery_mul_const_neon(vld1q_s16(poly + i), f, fq));
    }
}

/* Every coefficient, from [-q, 2q-1], to its residue in [0, q-1]: add q
 * where negative, subtract q, add q where that went negative.  The two
 * conditions are an arithmetic shift and an AND on eight lanes; there is no
 * select for a compiler to make a branch of.  Wired via
 * dispatch_table.kyber_poly_normalize.  out may be in. */
void ama_kyber_poly_normalize_neon(int16_t out[KYBER_N], const int16_t in[KYBER_N]) {
    const int16x8_t q = vdupq_n_s16(KYBER_Q);
    for (int i = 0; i < KYBER_N; i += 8) {
        int16x8_t c = vld1q_s16(in + i);
        c = add_s16(c, vandq_s16(vshrq_n_s16(c, 15), q));   /* [0, 2q-1] */
        c = sub_s16(c, q);
        c = add_s16(c, vandq_s16(vshrq_n_s16(c, 15), q));   /* [0, q-1] */
        vst1q_s16(out + i, c);
    }
}

/* ============================================================================
 * Base multiplication: r = a o b in the NTT domain (FIPS 203 Algorithm 11,
 * MultiplyNTTs).  Wired via dispatch_table.kyber_pointwise.
 *
 * Coefficients 4i..4i+3 are two degree-one polynomials, multiplied modulo
 * X^2 - zeta and X^2 + zeta with zeta = zetas[64 + i]:
 *
 *     r[0] = mont(mont(a1*b1) * zeta) + mont(a0*b0)
 *     r[1] = mont(a0*b1) + mont(a1*b0)
 *
 * LD2 puts the sixteen coefficients of a step into two vectors, the eight
 * even-indexed (every a0) and the eight odd-indexed (every a1), so the
 * eight products of a step are five Montgomery multiplications on whole
 * vectors, and ST2 interleaves the two results back.  The zeta vector is
 * {z, -z, z', -z', ...} for the four zetas of the step: public constants.
 *
 * montgomery_mul_neon(a, b) is montgomery_reduce((int32_t)a * b) of
 * src/c/ama_kyber.c on every pair of int16_t but one.  With a*b = H*2^16 + L
 * and t*q = H'*2^16 + L (the low halves are equal by construction), SQDMULH
 * gives 2H + c and 2H' + c for the same carry c of 2L, and the halving
 * subtract gives H - H', the scalar's (a*b - t*q) >> 16.  SQDMULH saturates
 * for a = b = -32768 alone, where the scalar gives 16384 and this 16383.
 * No caller can pass it: both operands are outputs of the forward transform
 * or of a reduction, in [-q, q].  r may be a or b.
 * ============================================================================ */
void ama_kyber_poly_pointwise_neon(int16_t r[KYBER_N],
                                   const int16_t a[KYBER_N],
                                   const int16_t b[KYBER_N],
                                   const int16_t zetas[128]) {
    for (int i = 0; i < KYBER_N / 16; i++) {
        const int16x4_t z = vld1_s16(zetas + 64 + 4 * i);
        const int16x4_t nz = vneg_s16(z);
        const int16x8_t zeta = vcombine_s16(vzip1_s16(z, nz), vzip2_s16(z, nz));
        const int16x8x2_t av = vld2q_s16(a + 16 * i);
        const int16x8x2_t bv = vld2q_s16(b + 16 * i);
        int16x8x2_t rv;

        rv.val[0] = add_s16(montgomery_mul_neon(montgomery_mul_neon(av.val[1], bv.val[1]), zeta),
                            montgomery_mul_neon(av.val[0], bv.val[0]));
        rv.val[1] = add_s16(montgomery_mul_neon(av.val[0], bv.val[1]),
                            montgomery_mul_neon(av.val[1], bv.val[0]));
        vst2q_s16(r + 16 * i, rv);
    }
}

/* ============================================================================
 * Centred binomial sampling, eta = 2 (FIPS 203 Algorithm 8).  Wired via
 * dispatch_table.kyber_cbd2.
 *
 * A coefficient is (b0 + b1) - (b2 + b3) for four consecutive bits, so a
 * byte holds two coefficients, in its low and its high nibble.  Sixteen
 * bytes at a time: d = (t & 0x55) + ((t >> 1) & 0x55) is the four two-bit
 * sums of each byte, the byte is widened to a 16-bit lane by interleaving
 * with zero (ZIP; the widening shift's preferred name, UXTL, is not on the
 * DIT list), and the two coefficients of each lane are interleaved into
 * place.  The bytes are the secret: the noise s, e, r, e1 and e2.
 * ============================================================================ */
void ama_kyber_cbd2_neon(int16_t poly[KYBER_N], const uint8_t buf[128]) {
    const uint8x16_t m55 = vdupq_n_u8(0x55);
    const uint8x16_t zero = vdupq_n_u8(0);
    const uint16x8_t m3 = vdupq_n_u16(3);

    for (int i = 0; i < 128 / 16; i++) {
        const uint8x16_t t = vld1q_u8(buf + 16 * i);
        const uint8x16_t d = vaddq_u8(vandq_u8(t, m55), vandq_u8(vshrq_n_u8(t, 1), m55));
        for (int half = 0; half < 2; half++) {
            const uint16x8_t x = vreinterpretq_u16_u8(half == 0 ? vzip1q_u8(d, zero)
                                                                : vzip2q_u8(d, zero));
            const uint16x8_t lo = vsubq_u16(vandq_u16(x, m3), vandq_u16(vshrq_n_u16(x, 2), m3));
            const uint16x8_t hi = vsubq_u16(vandq_u16(vshrq_n_u16(x, 4), m3), vshrq_n_u16(x, 6));
            int16_t *const out = poly + 32 * i + 16 * half;
            vst1q_s16(out, vreinterpretq_s16_u16(vzip1q_u16(lo, hi)));
            vst1q_s16(out + 8, vreinterpretq_s16_u16(vzip2q_u16(lo, hi)));
        }
    }
}

#else
typedef int ama_kyber_neon_not_available;
#endif /* __aarch64__ */
