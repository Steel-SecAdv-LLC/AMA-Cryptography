/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_dilithium_avx2.c
 * @brief AVX2-optimized ML-DSA-65 (Dilithium) NTT and polynomial operations
 *
 * Hand-written AVX2 intrinsics for ML-DSA-65 (FIPS 204):
 *   - Vectorized NTT with q=8380417 (32-bit coefficients, 8 per YMM register)
 *   - Vectorized rejection sampling from SHA-3 output
 *   - Vectorized polynomial arithmetic (add, sub, pointwise multiply)
 *   - Vectorized power2round, decompose, make_hint operations
 *
 * Dilithium uses q = 8380417, 23-bit coefficients => 8 int32 per YMM register.
 *
 * AI Co-Architects: Eris + | Eden ~ | Devin * | Claude @
 */

#include "../internal/ama_string_ops.h"  /* first: no vector register holds what memcpy/memset move */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#include "ama_cryptography.h"
#include "ama_avx2_internal.h"

/* MSVC needs <intrin.h> for __popcnt; GCC/Clang expose __builtin_popcount
 * unconditionally once <immintrin.h> is included. */
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

/* AMA_MAYBE_UNUSED is provided by ama_avx2_internal.h. */

/* Portable 32-bit popcount.  __builtin_popcount is GCC/Clang-specific;
 * MSVC provides __popcnt with matching semantics.  Wrapped in a static
 * inline so the per-toolchain selection stays out of the hot loop. */
static inline unsigned int ama_popcount_u32(uint32_t x) {
#if defined(_MSC_VER) && !defined(__clang__)
    return (unsigned int)__popcnt(x);
#else
    return (unsigned int)__builtin_popcount(x);
#endif
}

/* ML-DSA-65 parameters */
#define DILITHIUM_Q        8380417
#define DILITHIUM_N        256
#define DILITHIUM_D        13
#define DILITHIUM_GAMMA1   (1 << 19)
#define DILITHIUM_GAMMA2   ((DILITHIUM_Q - 1) / 32)

/* Montgomery constant: R = 2^32 mod q */
#define DILITHIUM_MONT     4193792  /* 2^32 mod q */
#define DILITHIUM_QINV     58728449 /* q^{-1} mod 2^32 */

/* ============================================================================
 * Conditional addition of q (reduce to [0, q))
 * ============================================================================ */
static inline AMA_MAYBE_UNUSED __m256i caddq_avx2(__m256i a) {
    const __m256i q    = _mm256_set1_epi32(DILITHIUM_Q);
    const __m256i zero = _mm256_setzero_si256();
    /* mask = (a < 0) ? 0xFFFFFFFF : 0 */
    __m256i mask = _mm256_cmpgt_epi32(zero, a);
    __m256i addend = _mm256_and_si256(mask, q);
    return _mm256_add_epi32(a, addend);
}

/* ============================================================================
 * Montgomery products for ML-DSA on eight lanes
 *
 * dil_montgomery_reduce((int64_t)a * b) of src/c/ama_dilithium.c, bit for
 * bit:
 *
 *     t = (int32_t)(a * b * q^-1)           low 32 bits
 *     r = (a * b - (int64_t)t * q) >> 32
 *
 * VPMULDQ multiplies the low signed dword of each 64-bit lane, so one
 * product covers lanes 0, 2, 4 and 6 and a second, on operands shifted down
 * by 32, covers the odd ones.  a * b and t * q agree in their low 32 bits
 * (that is what t is), so the 64-bit difference has a zero low half and r
 * in its high half: for the odd lanes r is already where it belongs, and
 * for the even ones a shift brings it down.
 *
 * Eleven instructions a vector where one operand is a zeta, whose q^-1
 * multiple is formed once and not per vector, and twelve where neither is.
 * Until 2026-12-06 the product took apart both 64-bit halves with AND,
 * shift and OR before reducing them, about twenty a vector; the three
 * layers of each transform that pair coefficients inside one register were
 * scalar code behind three value barriers a coefficient (which is what kept
 * clang from re-vectorising them through VSHUFPS); and the polynomial was
 * staged through a 1 KiB stack array that then had to be scrubbed.  The
 * two trees are measured against each other in CHANGELOG.md's entry of
 * that date.
 * ============================================================================ */

/* A zeta as the product wants it: itself and its q^-1 multiple, each with
 * its odd lanes also moved down to even.  Zetas are public. */
typedef struct {
    __m256i z;
    __m256i zq;
    __m256i z_odd;
    __m256i zq_odd;
} dil_zeta_avx2;

/* One zeta for all eight lanes.  Filled in place, here and below: a
 * structure of four vectors returned by value is a call to memcpy in an
 * unoptimised clang build, and this library calls no libc copy routine. */
static inline void dil_zeta_all_avx2(dil_zeta_avx2 *r, int32_t zeta) {
    r->z = _mm256_set1_epi32(zeta);
    r->zq = _mm256_set1_epi32((int32_t)((uint32_t)zeta * (uint32_t)DILITHIUM_QINV));
    r->z_odd = r->z;
    r->zq_odd = r->zq;
}

/* A zeta a lane. */
static inline void dil_zeta_lanes_avx2(dil_zeta_avx2 *r, __m256i zeta) {
    r->z = zeta;
    r->zq = _mm256_mullo_epi32(zeta, _mm256_set1_epi32(DILITHIUM_QINV));
    r->z_odd = _mm256_srli_epi64(r->z, 32);
    r->zq_odd = _mm256_srli_epi64(r->zq, 32);
}

static inline __m256i dil_neg_avx2(__m256i zeta) {
    return _mm256_sub_epi32(_mm256_setzero_si256(), zeta);
}

/* dil_montgomery_reduce((int64_t)zeta * b). */
static inline __m256i dil_mont_zeta_avx2(__m256i b, const dil_zeta_avx2 *zeta) {
    const __m256i q = _mm256_set1_epi32(DILITHIUM_Q);
    const __m256i b_odd = _mm256_srli_epi64(b, 32);
    const __m256i p_even = _mm256_mul_epi32(b, zeta->z);
    const __m256i p_odd = _mm256_mul_epi32(b_odd, zeta->z_odd);
    const __m256i t_even = _mm256_mul_epi32(b, zeta->zq);
    const __m256i t_odd = _mm256_mul_epi32(b_odd, zeta->zq_odd);
    const __m256i r_even = _mm256_sub_epi64(p_even, _mm256_mul_epi32(t_even, q));
    const __m256i r_odd = _mm256_sub_epi64(p_odd, _mm256_mul_epi32(t_odd, q));
    return _mm256_blend_epi32(_mm256_srli_epi64(r_even, 32), r_odd, 0xAA);
}

/* dil_montgomery_reduce((int64_t)a * b), neither operand a constant. */
static inline __m256i dil_mont_mul_avx2(__m256i a, __m256i b) {
    const __m256i q = _mm256_set1_epi32(DILITHIUM_Q);
    const __m256i qinv = _mm256_set1_epi32(DILITHIUM_QINV);
    const __m256i p_even = _mm256_mul_epi32(a, b);
    const __m256i p_odd = _mm256_mul_epi32(_mm256_srli_epi64(a, 32), _mm256_srli_epi64(b, 32));
    const __m256i t_even = _mm256_mul_epi32(p_even, qinv);
    const __m256i t_odd = _mm256_mul_epi32(p_odd, qinv);
    const __m256i r_even = _mm256_sub_epi64(p_even, _mm256_mul_epi32(t_even, q));
    const __m256i r_odd = _mm256_sub_epi64(p_odd, _mm256_mul_epi32(t_odd, q));
    return _mm256_blend_epi32(_mm256_srli_epi64(r_even, 32), r_odd, 0xAA);
}

/* The forward (Cooley-Tukey) butterfly of dil_ntt_scalar. */
static inline void dil_fwd_avx2(__m256i *a, __m256i *b, const dil_zeta_avx2 *zeta) {
    const __m256i t = dil_mont_zeta_avx2(*b, zeta);
    *b = _mm256_sub_epi32(*a, t);
    *a = _mm256_add_epi32(*a, t);
}

/* The inverse (Gentleman-Sande) butterfly of dil_invntt_scalar. */
static inline void dil_inv_avx2(__m256i *a, __m256i *b, const dil_zeta_avx2 *zeta) {
    const __m256i t = *a;
    *a = _mm256_add_epi32(t, *b);
    *b = dil_mont_zeta_avx2(_mm256_sub_epi32(t, *b), zeta);
}

static inline __m256i dil_load_avx2(const int32_t *p) {
    return _mm256_loadu_si256((const __m256i *)p);
}

static inline void dil_store_avx2(int32_t *p, __m256i v) {
    _mm256_storeu_si256((__m256i *)p, v);
}

/* ============================================================================
 * Forward NTT for an ML-DSA polynomial
 *
 * The eight layers of dil_ntt_scalar (src/c/ama_dilithium.c) with the same
 * zeta for the same pair, so the result is that function's bit for bit;
 * tests/c/test_dilithium_ntt_equiv.c holds the two together.  zetas[] is
 * read as that function reads it: zetas[1] for len 128, [2..3] for 64,
 * [4..7] for 32, [8..15] for 16, [16..31] for 8, [32..63] for 4,
 * [64..127] for 2 and [128..255] for 1.
 *
 * Layers are taken two at a time while a butterfly joins whole registers,
 * each four-register tuple loaded once and stored once (Seiler 2018, "Faster
 * AVX2 optimized NTT multiplication for Ring-LWE lattice cryptography",
 * section 4).  The last four are taken together on sixteen coefficients:
 * len 8 joins the two registers as they are, and for len 4, 2 and 1 the
 * halves a butterfly joins are first shuffled into separate registers.
 * With x0..x15 the sixteen coefficients:
 *
 *   len 4   VPERM2I128      [x0..x3 | x8..x11]          [x4..x7 | x12..x15]
 *   len 2   VPUNPCK[LH]QDQ  [x0 x1 x4 x5 | x8 x9 ..]    [x2 x3 x6 x7 | ..]
 *   len 1   VPSLLQ/VPSRLQ + VPBLENDD
 *                           [x0 x2 x4 x6 | x8 x10 ..]   [x1 x3 x5 x7 | ..]
 *
 * and VPUNPCK[LH]DQ and VPERM2I128 put them back in order.  The zetas of a
 * layer are laid across the lanes to match, with VPERMD from the table.
 * Nothing is staged on the stack and the polynomial is transformed in
 * place.
 * ============================================================================ */
void ama_dilithium_ntt_avx2(int32_t poly[DILITHIUM_N],
                             const int32_t zetas[256]) {
    /* len 128 and 64 */
    {
        dil_zeta_avx2 z128;
        dil_zeta_all_avx2(&z128, zetas[1]);
        dil_zeta_avx2 z64a;
        dil_zeta_all_avx2(&z64a, zetas[2]);
        dil_zeta_avx2 z64b;
        dil_zeta_all_avx2(&z64b, zetas[3]);
        for (int i = 0; i < 64; i += 8) {
            __m256i a = dil_load_avx2(poly + i);
            __m256i b = dil_load_avx2(poly + i + 64);
            __m256i c = dil_load_avx2(poly + i + 128);
            __m256i d = dil_load_avx2(poly + i + 192);
            dil_fwd_avx2(&a, &c, &z128);
            dil_fwd_avx2(&b, &d, &z128);
            dil_fwd_avx2(&a, &b, &z64a);
            dil_fwd_avx2(&c, &d, &z64b);
            dil_store_avx2(poly + i, a);
            dil_store_avx2(poly + i + 64, b);
            dil_store_avx2(poly + i + 128, c);
            dil_store_avx2(poly + i + 192, d);
        }
    }

    /* len 32 and 16, in each quarter of the polynomial */
    for (int s = 0; s < 4; s++) {
        int32_t *p = poly + 64 * s;
        dil_zeta_avx2 z32;
        dil_zeta_all_avx2(&z32, zetas[4 + s]);
        dil_zeta_avx2 z16a;
        dil_zeta_all_avx2(&z16a, zetas[8 + 2 * s]);
        dil_zeta_avx2 z16b;
        dil_zeta_all_avx2(&z16b, zetas[9 + 2 * s]);
        for (int i = 0; i < 16; i += 8) {
            __m256i a = dil_load_avx2(p + i);
            __m256i b = dil_load_avx2(p + i + 16);
            __m256i c = dil_load_avx2(p + i + 32);
            __m256i d = dil_load_avx2(p + i + 48);
            dil_fwd_avx2(&a, &c, &z32);
            dil_fwd_avx2(&b, &d, &z32);
            dil_fwd_avx2(&a, &b, &z16a);
            dil_fwd_avx2(&c, &d, &z16b);
            dil_store_avx2(p + i, a);
            dil_store_avx2(p + i + 16, b);
            dil_store_avx2(p + i + 32, c);
            dil_store_avx2(p + i + 48, d);
        }
    }

    /* len 8, 4, 2 and 1, sixteen coefficients at a time.  The table reads
     * below take eight entries for the two or four a block uses; the last
     * of them ends at zetas[69] and zetas[131]. */
    const __m256i spread4 = _mm256_setr_epi32(0, 0, 0, 0, 1, 1, 1, 1);
    const __m256i spread2 = _mm256_setr_epi32(0, 0, 1, 1, 2, 2, 3, 3);
    for (int s = 0; s < 16; s++) {
        int32_t *p = poly + 16 * s;
        __m256i a = dil_load_avx2(p);
        __m256i b = dil_load_avx2(p + 8);
        dil_zeta_avx2 z;
        dil_zeta_all_avx2(&z, zetas[16 + s]);
        dil_fwd_avx2(&a, &b, &z);

        __m256i lo = _mm256_permute2x128_si256(a, b, 0x20);
        __m256i hi = _mm256_permute2x128_si256(a, b, 0x31);
        dil_zeta_lanes_avx2(
            &z, _mm256_permutevar8x32_epi32(dil_load_avx2(zetas + 32 + 2 * s), spread4));
        dil_fwd_avx2(&lo, &hi, &z);

        a = _mm256_unpacklo_epi64(lo, hi);
        b = _mm256_unpackhi_epi64(lo, hi);
        dil_zeta_lanes_avx2(
            &z, _mm256_permutevar8x32_epi32(dil_load_avx2(zetas + 64 + 4 * s), spread2));
        dil_fwd_avx2(&a, &b, &z);

        lo = _mm256_blend_epi32(a, _mm256_slli_epi64(b, 32), 0xAA);
        hi = _mm256_blend_epi32(_mm256_srli_epi64(a, 32), b, 0xAA);
        dil_zeta_lanes_avx2(&z, dil_load_avx2(zetas + 128 + 8 * s));
        dil_fwd_avx2(&lo, &hi, &z);

        a = _mm256_unpacklo_epi32(lo, hi);
        b = _mm256_unpackhi_epi32(lo, hi);
        dil_store_avx2(p, _mm256_permute2x128_si256(a, b, 0x20));
        dil_store_avx2(p + 8, _mm256_permute2x128_si256(a, b, 0x31));
    }
}

/* ============================================================================
 * Inverse NTT for an ML-DSA polynomial
 *
 * dil_invntt_scalar bit for bit, the final scaling by 41978
 * (2^32 / 256 mod q, in Montgomery form) included: that function reads the
 * table downwards from zetas[255] and negates, so the pair starting at
 * coefficient 2m takes -zetas[255 - m] at len 1, the group starting at 4g
 * takes -zetas[127 - g] at len 2, and so on up to -zetas[1] at len 128.
 *
 * The four layers that pair coefficients inside sixteen come first, the
 * forward transform's shuffles in the other order:
 *
 *   len 1   VPSHUFD + VPUNPCK[LH]QDQ
 *                         [x0 x2 x8 x10 | x4 x6 x12 x14]  [x1 x3 x9 x11 | ..]
 *   len 2   VPSLLQ/VPSRLQ + VPBLENDD
 *                         [x0 x1 x8 x9 | x4 x5 x12 x13]   [x2 x3 x10 x11 | ..]
 *   len 4   VPUNPCK[LH]QDQ + VPERM2I128
 *                         [x0..x3 | x8..x11]              [x4..x7 | x12..x15]
 *   len 8   VPERM2I128    [x0..x7]                        [x8..x15]
 *
 * The table reads take eight entries each; the lowest starts at zetas[32].
 * ============================================================================ */
void ama_dilithium_invntt_avx2(int32_t poly[DILITHIUM_N],
                                const int32_t zetas[256]) {
    const __m256i order1 = _mm256_setr_epi32(7, 6, 3, 2, 5, 4, 1, 0);
    const __m256i order2 = _mm256_setr_epi32(3, 3, 1, 1, 2, 2, 0, 0);
    const __m256i order4 = _mm256_setr_epi32(1, 1, 1, 1, 0, 0, 0, 0);
    for (int s = 0; s < 16; s++) {
        int32_t *p = poly + 16 * s;
        __m256i a = _mm256_shuffle_epi32(dil_load_avx2(p), 0xD8);
        __m256i b = _mm256_shuffle_epi32(dil_load_avx2(p + 8), 0xD8);
        __m256i lo = _mm256_unpacklo_epi64(a, b);
        __m256i hi = _mm256_unpackhi_epi64(a, b);
        dil_zeta_avx2 z;
        dil_zeta_lanes_avx2(&z, dil_neg_avx2(_mm256_permutevar8x32_epi32(
                                    dil_load_avx2(zetas + 248 - 8 * s), order1)));
        dil_inv_avx2(&lo, &hi, &z);

        a = _mm256_blend_epi32(lo, _mm256_slli_epi64(hi, 32), 0xAA);
        b = _mm256_blend_epi32(_mm256_srli_epi64(lo, 32), hi, 0xAA);
        dil_zeta_lanes_avx2(&z, dil_neg_avx2(_mm256_permutevar8x32_epi32(
                                    dil_load_avx2(zetas + 124 - 4 * s), order2)));
        dil_inv_avx2(&a, &b, &z);

        lo = _mm256_unpacklo_epi64(a, b);
        hi = _mm256_unpackhi_epi64(a, b);
        a = _mm256_permute2x128_si256(lo, hi, 0x20);
        b = _mm256_permute2x128_si256(lo, hi, 0x31);
        dil_zeta_lanes_avx2(&z, dil_neg_avx2(_mm256_permutevar8x32_epi32(
                                    dil_load_avx2(zetas + 62 - 2 * s), order4)));
        dil_inv_avx2(&a, &b, &z);

        lo = _mm256_permute2x128_si256(a, b, 0x20);
        hi = _mm256_permute2x128_si256(a, b, 0x31);
        dil_zeta_all_avx2(&z, -zetas[31 - s]);
        dil_inv_avx2(&lo, &hi, &z);
        dil_store_avx2(p, lo);
        dil_store_avx2(p + 8, hi);
    }

    /* len 16 and 32, in each quarter of the polynomial */
    for (int s = 0; s < 4; s++) {
        int32_t *p = poly + 64 * s;
        dil_zeta_avx2 z16a;
        dil_zeta_all_avx2(&z16a, -zetas[15 - 2 * s]);
        dil_zeta_avx2 z16b;
        dil_zeta_all_avx2(&z16b, -zetas[14 - 2 * s]);
        dil_zeta_avx2 z32;
        dil_zeta_all_avx2(&z32, -zetas[7 - s]);
        for (int i = 0; i < 16; i += 8) {
            __m256i a = dil_load_avx2(p + i);
            __m256i b = dil_load_avx2(p + i + 16);
            __m256i c = dil_load_avx2(p + i + 32);
            __m256i d = dil_load_avx2(p + i + 48);
            dil_inv_avx2(&a, &b, &z16a);
            dil_inv_avx2(&c, &d, &z16b);
            dil_inv_avx2(&a, &c, &z32);
            dil_inv_avx2(&b, &d, &z32);
            dil_store_avx2(p + i, a);
            dil_store_avx2(p + i + 16, b);
            dil_store_avx2(p + i + 32, c);
            dil_store_avx2(p + i + 48, d);
        }
    }

    /* len 64 and 128, and the scaling, before the one store */
    {
        dil_zeta_avx2 z64a;
        dil_zeta_all_avx2(&z64a, -zetas[3]);
        dil_zeta_avx2 z64b;
        dil_zeta_all_avx2(&z64b, -zetas[2]);
        dil_zeta_avx2 z128;
        dil_zeta_all_avx2(&z128, -zetas[1]);
        dil_zeta_avx2 scale;
        dil_zeta_all_avx2(&scale, 41978);
        for (int i = 0; i < 64; i += 8) {
            __m256i a = dil_load_avx2(poly + i);
            __m256i b = dil_load_avx2(poly + i + 64);
            __m256i c = dil_load_avx2(poly + i + 128);
            __m256i d = dil_load_avx2(poly + i + 192);
            dil_inv_avx2(&a, &b, &z64a);
            dil_inv_avx2(&c, &d, &z64b);
            dil_inv_avx2(&a, &c, &z128);
            dil_inv_avx2(&b, &d, &z128);
            dil_store_avx2(poly + i, dil_mont_zeta_avx2(a, &scale));
            dil_store_avx2(poly + i + 64, dil_mont_zeta_avx2(b, &scale));
            dil_store_avx2(poly + i + 128, dil_mont_zeta_avx2(c, &scale));
            dil_store_avx2(poly + i + 192, dil_mont_zeta_avx2(d, &scale));
        }
    }
}

/* ============================================================================
 * Pointwise product in the NTT domain: dil_montgomery_reduce(a[i] * b[i])
 * ============================================================================ */
void ama_dilithium_poly_pointwise_avx2(int32_t r[DILITHIUM_N],
                                        const int32_t a[DILITHIUM_N],
                                        const int32_t b[DILITHIUM_N]) {
    for (int i = 0; i < DILITHIUM_N; i += 8)
        dil_store_avx2(r + i, dil_mont_mul_avx2(dil_load_avx2(a + i), dil_load_avx2(b + i)));
}

/* ============================================================================
 * Polynomial addition
 * ============================================================================ */
static AMA_MAYBE_UNUSED void ama_dilithium_poly_add_avx2(int32_t r[DILITHIUM_N],
                                  const int32_t a[DILITHIUM_N],
                                  const int32_t b[DILITHIUM_N]) {
    for (int i = 0; i < 32; i++) {
        __m256i va = _mm256_loadu_si256((const __m256i *)(a + i * 8));
        __m256i vb = _mm256_loadu_si256((const __m256i *)(b + i * 8));
        _mm256_storeu_si256((__m256i *)(r + i * 8), _mm256_add_epi32(va, vb));
    }
}

/* ============================================================================
 * Polynomial subtraction
 * ============================================================================ */
static AMA_MAYBE_UNUSED void ama_dilithium_poly_sub_avx2(int32_t r[DILITHIUM_N],
                                  const int32_t a[DILITHIUM_N],
                                  const int32_t b[DILITHIUM_N]) {
    for (int i = 0; i < 32; i++) {
        __m256i va = _mm256_loadu_si256((const __m256i *)(a + i * 8));
        __m256i vb = _mm256_loadu_si256((const __m256i *)(b + i * 8));
        _mm256_storeu_si256((__m256i *)(r + i * 8), _mm256_sub_epi32(va, vb));
    }
}

/* ============================================================================
 * Vectorized power2round: decompose a into (a1, a0) where a = a1*2^d + a0
 * ============================================================================ */
static AMA_MAYBE_UNUSED void ama_dilithium_power2round_avx2(int32_t a1[DILITHIUM_N],
                                     int32_t a0[DILITHIUM_N],
                                     const int32_t a[DILITHIUM_N]) {
    const __m256i d_mask = _mm256_set1_epi32((1 << DILITHIUM_D) - 1);
    const __m256i half_d = _mm256_set1_epi32(1 << (DILITHIUM_D - 1));

    for (int i = 0; i < 32; i++) {
        __m256i va = _mm256_loadu_si256((const __m256i *)(a + i * 8));
        /* a0 = a mod 2^d (centered) */
        __m256i va0 = _mm256_and_si256(va, d_mask);
        va0 = _mm256_sub_epi32(va0, half_d);
        /* a1 = (a - a0) >> d */
        __m256i va1 = _mm256_sub_epi32(va, va0);
        va1 = _mm256_srai_epi32(va1, DILITHIUM_D);
        _mm256_storeu_si256((__m256i *)(a0 + i * 8), va0);
        _mm256_storeu_si256((__m256i *)(a1 + i * 8), va1);
    }
}

/* ============================================================================
 * Vectorized rejection sampling (FIPS 204 §7.3 / SampleInBall domain).
 *
 * Each iteration processes 24 bytes of SHAKE128 output, producing 8
 * candidate 23-bit coefficients (3 bytes per candidate), masking them to
 * 23 bits, comparing in parallel against DILITHIUM_Q, then compacting
 * the accepted lanes to the front via _mm256_permutevar8x32_epi32 with
 * a precomputed 256-entry permutation LUT.  The compacted result is
 * unaligned-stored into the output buffer and ctr is advanced by the
 * popcount of the accept mask.
 *
 * Throughput: best case 8 candidates per 24-byte SHAKE chunk vs. 1 per
 * 3 bytes in the scalar loop — ~8× if the rejection rate is ignored, or
 * ~7× net given ML-DSA-65's ~0.2% reject rate and the AVX2 overhead.
 *
 * Constant-time contract (INVARIANT-12): rejection rate and accept mask
 * depend only on the public SHAKE128 stream (expanded from ρ || nonce,
 * both public).  Compaction LUT is a public constant, never indexed by
 * secret data.  A scalar tail (< 24 bytes left, or within the last few
 * output slots) handles the edge where a full AVX2 chunk would overflow.
 * ============================================================================ */

/* 256-entry compaction LUT for _mm256_permutevar8x32_epi32.
 * For an 8-bit accept mask m, rej_compaction_lut[m] is a vector of 8
 * int32 lane indices that moves each accepted lane to the front and
 * leaves the trailing (rejected) lanes with arbitrary values (don't-care;
 * they are overwritten on the next store because ctr advances only by
 * popcount(m)).  Generated mechanically by tools/gen_rej_compaction_lut.py;
 * re-generate and re-paste if the output shape ever changes. */
static const int32_t rej_compaction_lut[256][8] = {
    { 0, 0, 0, 0, 0, 0, 0, 0 }, { 0, 0, 0, 0, 0, 0, 0, 0 },
    { 1, 0, 0, 0, 0, 0, 0, 0 }, { 0, 1, 0, 0, 0, 0, 0, 0 },
    { 2, 0, 0, 0, 0, 0, 0, 0 }, { 0, 2, 0, 0, 0, 0, 0, 0 },
    { 1, 2, 0, 0, 0, 0, 0, 0 }, { 0, 1, 2, 0, 0, 0, 0, 0 },
    { 3, 0, 0, 0, 0, 0, 0, 0 }, { 0, 3, 0, 0, 0, 0, 0, 0 },
    { 1, 3, 0, 0, 0, 0, 0, 0 }, { 0, 1, 3, 0, 0, 0, 0, 0 },
    { 2, 3, 0, 0, 0, 0, 0, 0 }, { 0, 2, 3, 0, 0, 0, 0, 0 },
    { 1, 2, 3, 0, 0, 0, 0, 0 }, { 0, 1, 2, 3, 0, 0, 0, 0 },
    { 4, 0, 0, 0, 0, 0, 0, 0 }, { 0, 4, 0, 0, 0, 0, 0, 0 },
    { 1, 4, 0, 0, 0, 0, 0, 0 }, { 0, 1, 4, 0, 0, 0, 0, 0 },
    { 2, 4, 0, 0, 0, 0, 0, 0 }, { 0, 2, 4, 0, 0, 0, 0, 0 },
    { 1, 2, 4, 0, 0, 0, 0, 0 }, { 0, 1, 2, 4, 0, 0, 0, 0 },
    { 3, 4, 0, 0, 0, 0, 0, 0 }, { 0, 3, 4, 0, 0, 0, 0, 0 },
    { 1, 3, 4, 0, 0, 0, 0, 0 }, { 0, 1, 3, 4, 0, 0, 0, 0 },
    { 2, 3, 4, 0, 0, 0, 0, 0 }, { 0, 2, 3, 4, 0, 0, 0, 0 },
    { 1, 2, 3, 4, 0, 0, 0, 0 }, { 0, 1, 2, 3, 4, 0, 0, 0 },
    { 5, 0, 0, 0, 0, 0, 0, 0 }, { 0, 5, 0, 0, 0, 0, 0, 0 },
    { 1, 5, 0, 0, 0, 0, 0, 0 }, { 0, 1, 5, 0, 0, 0, 0, 0 },
    { 2, 5, 0, 0, 0, 0, 0, 0 }, { 0, 2, 5, 0, 0, 0, 0, 0 },
    { 1, 2, 5, 0, 0, 0, 0, 0 }, { 0, 1, 2, 5, 0, 0, 0, 0 },
    { 3, 5, 0, 0, 0, 0, 0, 0 }, { 0, 3, 5, 0, 0, 0, 0, 0 },
    { 1, 3, 5, 0, 0, 0, 0, 0 }, { 0, 1, 3, 5, 0, 0, 0, 0 },
    { 2, 3, 5, 0, 0, 0, 0, 0 }, { 0, 2, 3, 5, 0, 0, 0, 0 },
    { 1, 2, 3, 5, 0, 0, 0, 0 }, { 0, 1, 2, 3, 5, 0, 0, 0 },
    { 4, 5, 0, 0, 0, 0, 0, 0 }, { 0, 4, 5, 0, 0, 0, 0, 0 },
    { 1, 4, 5, 0, 0, 0, 0, 0 }, { 0, 1, 4, 5, 0, 0, 0, 0 },
    { 2, 4, 5, 0, 0, 0, 0, 0 }, { 0, 2, 4, 5, 0, 0, 0, 0 },
    { 1, 2, 4, 5, 0, 0, 0, 0 }, { 0, 1, 2, 4, 5, 0, 0, 0 },
    { 3, 4, 5, 0, 0, 0, 0, 0 }, { 0, 3, 4, 5, 0, 0, 0, 0 },
    { 1, 3, 4, 5, 0, 0, 0, 0 }, { 0, 1, 3, 4, 5, 0, 0, 0 },
    { 2, 3, 4, 5, 0, 0, 0, 0 }, { 0, 2, 3, 4, 5, 0, 0, 0 },
    { 1, 2, 3, 4, 5, 0, 0, 0 }, { 0, 1, 2, 3, 4, 5, 0, 0 },
    { 6, 0, 0, 0, 0, 0, 0, 0 }, { 0, 6, 0, 0, 0, 0, 0, 0 },
    { 1, 6, 0, 0, 0, 0, 0, 0 }, { 0, 1, 6, 0, 0, 0, 0, 0 },
    { 2, 6, 0, 0, 0, 0, 0, 0 }, { 0, 2, 6, 0, 0, 0, 0, 0 },
    { 1, 2, 6, 0, 0, 0, 0, 0 }, { 0, 1, 2, 6, 0, 0, 0, 0 },
    { 3, 6, 0, 0, 0, 0, 0, 0 }, { 0, 3, 6, 0, 0, 0, 0, 0 },
    { 1, 3, 6, 0, 0, 0, 0, 0 }, { 0, 1, 3, 6, 0, 0, 0, 0 },
    { 2, 3, 6, 0, 0, 0, 0, 0 }, { 0, 2, 3, 6, 0, 0, 0, 0 },
    { 1, 2, 3, 6, 0, 0, 0, 0 }, { 0, 1, 2, 3, 6, 0, 0, 0 },
    { 4, 6, 0, 0, 0, 0, 0, 0 }, { 0, 4, 6, 0, 0, 0, 0, 0 },
    { 1, 4, 6, 0, 0, 0, 0, 0 }, { 0, 1, 4, 6, 0, 0, 0, 0 },
    { 2, 4, 6, 0, 0, 0, 0, 0 }, { 0, 2, 4, 6, 0, 0, 0, 0 },
    { 1, 2, 4, 6, 0, 0, 0, 0 }, { 0, 1, 2, 4, 6, 0, 0, 0 },
    { 3, 4, 6, 0, 0, 0, 0, 0 }, { 0, 3, 4, 6, 0, 0, 0, 0 },
    { 1, 3, 4, 6, 0, 0, 0, 0 }, { 0, 1, 3, 4, 6, 0, 0, 0 },
    { 2, 3, 4, 6, 0, 0, 0, 0 }, { 0, 2, 3, 4, 6, 0, 0, 0 },
    { 1, 2, 3, 4, 6, 0, 0, 0 }, { 0, 1, 2, 3, 4, 6, 0, 0 },
    { 5, 6, 0, 0, 0, 0, 0, 0 }, { 0, 5, 6, 0, 0, 0, 0, 0 },
    { 1, 5, 6, 0, 0, 0, 0, 0 }, { 0, 1, 5, 6, 0, 0, 0, 0 },
    { 2, 5, 6, 0, 0, 0, 0, 0 }, { 0, 2, 5, 6, 0, 0, 0, 0 },
    { 1, 2, 5, 6, 0, 0, 0, 0 }, { 0, 1, 2, 5, 6, 0, 0, 0 },
    { 3, 5, 6, 0, 0, 0, 0, 0 }, { 0, 3, 5, 6, 0, 0, 0, 0 },
    { 1, 3, 5, 6, 0, 0, 0, 0 }, { 0, 1, 3, 5, 6, 0, 0, 0 },
    { 2, 3, 5, 6, 0, 0, 0, 0 }, { 0, 2, 3, 5, 6, 0, 0, 0 },
    { 1, 2, 3, 5, 6, 0, 0, 0 }, { 0, 1, 2, 3, 5, 6, 0, 0 },
    { 4, 5, 6, 0, 0, 0, 0, 0 }, { 0, 4, 5, 6, 0, 0, 0, 0 },
    { 1, 4, 5, 6, 0, 0, 0, 0 }, { 0, 1, 4, 5, 6, 0, 0, 0 },
    { 2, 4, 5, 6, 0, 0, 0, 0 }, { 0, 2, 4, 5, 6, 0, 0, 0 },
    { 1, 2, 4, 5, 6, 0, 0, 0 }, { 0, 1, 2, 4, 5, 6, 0, 0 },
    { 3, 4, 5, 6, 0, 0, 0, 0 }, { 0, 3, 4, 5, 6, 0, 0, 0 },
    { 1, 3, 4, 5, 6, 0, 0, 0 }, { 0, 1, 3, 4, 5, 6, 0, 0 },
    { 2, 3, 4, 5, 6, 0, 0, 0 }, { 0, 2, 3, 4, 5, 6, 0, 0 },
    { 1, 2, 3, 4, 5, 6, 0, 0 }, { 0, 1, 2, 3, 4, 5, 6, 0 },
    { 7, 0, 0, 0, 0, 0, 0, 0 }, { 0, 7, 0, 0, 0, 0, 0, 0 },
    { 1, 7, 0, 0, 0, 0, 0, 0 }, { 0, 1, 7, 0, 0, 0, 0, 0 },
    { 2, 7, 0, 0, 0, 0, 0, 0 }, { 0, 2, 7, 0, 0, 0, 0, 0 },
    { 1, 2, 7, 0, 0, 0, 0, 0 }, { 0, 1, 2, 7, 0, 0, 0, 0 },
    { 3, 7, 0, 0, 0, 0, 0, 0 }, { 0, 3, 7, 0, 0, 0, 0, 0 },
    { 1, 3, 7, 0, 0, 0, 0, 0 }, { 0, 1, 3, 7, 0, 0, 0, 0 },
    { 2, 3, 7, 0, 0, 0, 0, 0 }, { 0, 2, 3, 7, 0, 0, 0, 0 },
    { 1, 2, 3, 7, 0, 0, 0, 0 }, { 0, 1, 2, 3, 7, 0, 0, 0 },
    { 4, 7, 0, 0, 0, 0, 0, 0 }, { 0, 4, 7, 0, 0, 0, 0, 0 },
    { 1, 4, 7, 0, 0, 0, 0, 0 }, { 0, 1, 4, 7, 0, 0, 0, 0 },
    { 2, 4, 7, 0, 0, 0, 0, 0 }, { 0, 2, 4, 7, 0, 0, 0, 0 },
    { 1, 2, 4, 7, 0, 0, 0, 0 }, { 0, 1, 2, 4, 7, 0, 0, 0 },
    { 3, 4, 7, 0, 0, 0, 0, 0 }, { 0, 3, 4, 7, 0, 0, 0, 0 },
    { 1, 3, 4, 7, 0, 0, 0, 0 }, { 0, 1, 3, 4, 7, 0, 0, 0 },
    { 2, 3, 4, 7, 0, 0, 0, 0 }, { 0, 2, 3, 4, 7, 0, 0, 0 },
    { 1, 2, 3, 4, 7, 0, 0, 0 }, { 0, 1, 2, 3, 4, 7, 0, 0 },
    { 5, 7, 0, 0, 0, 0, 0, 0 }, { 0, 5, 7, 0, 0, 0, 0, 0 },
    { 1, 5, 7, 0, 0, 0, 0, 0 }, { 0, 1, 5, 7, 0, 0, 0, 0 },
    { 2, 5, 7, 0, 0, 0, 0, 0 }, { 0, 2, 5, 7, 0, 0, 0, 0 },
    { 1, 2, 5, 7, 0, 0, 0, 0 }, { 0, 1, 2, 5, 7, 0, 0, 0 },
    { 3, 5, 7, 0, 0, 0, 0, 0 }, { 0, 3, 5, 7, 0, 0, 0, 0 },
    { 1, 3, 5, 7, 0, 0, 0, 0 }, { 0, 1, 3, 5, 7, 0, 0, 0 },
    { 2, 3, 5, 7, 0, 0, 0, 0 }, { 0, 2, 3, 5, 7, 0, 0, 0 },
    { 1, 2, 3, 5, 7, 0, 0, 0 }, { 0, 1, 2, 3, 5, 7, 0, 0 },
    { 4, 5, 7, 0, 0, 0, 0, 0 }, { 0, 4, 5, 7, 0, 0, 0, 0 },
    { 1, 4, 5, 7, 0, 0, 0, 0 }, { 0, 1, 4, 5, 7, 0, 0, 0 },
    { 2, 4, 5, 7, 0, 0, 0, 0 }, { 0, 2, 4, 5, 7, 0, 0, 0 },
    { 1, 2, 4, 5, 7, 0, 0, 0 }, { 0, 1, 2, 4, 5, 7, 0, 0 },
    { 3, 4, 5, 7, 0, 0, 0, 0 }, { 0, 3, 4, 5, 7, 0, 0, 0 },
    { 1, 3, 4, 5, 7, 0, 0, 0 }, { 0, 1, 3, 4, 5, 7, 0, 0 },
    { 2, 3, 4, 5, 7, 0, 0, 0 }, { 0, 2, 3, 4, 5, 7, 0, 0 },
    { 1, 2, 3, 4, 5, 7, 0, 0 }, { 0, 1, 2, 3, 4, 5, 7, 0 },
    { 6, 7, 0, 0, 0, 0, 0, 0 }, { 0, 6, 7, 0, 0, 0, 0, 0 },
    { 1, 6, 7, 0, 0, 0, 0, 0 }, { 0, 1, 6, 7, 0, 0, 0, 0 },
    { 2, 6, 7, 0, 0, 0, 0, 0 }, { 0, 2, 6, 7, 0, 0, 0, 0 },
    { 1, 2, 6, 7, 0, 0, 0, 0 }, { 0, 1, 2, 6, 7, 0, 0, 0 },
    { 3, 6, 7, 0, 0, 0, 0, 0 }, { 0, 3, 6, 7, 0, 0, 0, 0 },
    { 1, 3, 6, 7, 0, 0, 0, 0 }, { 0, 1, 3, 6, 7, 0, 0, 0 },
    { 2, 3, 6, 7, 0, 0, 0, 0 }, { 0, 2, 3, 6, 7, 0, 0, 0 },
    { 1, 2, 3, 6, 7, 0, 0, 0 }, { 0, 1, 2, 3, 6, 7, 0, 0 },
    { 4, 6, 7, 0, 0, 0, 0, 0 }, { 0, 4, 6, 7, 0, 0, 0, 0 },
    { 1, 4, 6, 7, 0, 0, 0, 0 }, { 0, 1, 4, 6, 7, 0, 0, 0 },
    { 2, 4, 6, 7, 0, 0, 0, 0 }, { 0, 2, 4, 6, 7, 0, 0, 0 },
    { 1, 2, 4, 6, 7, 0, 0, 0 }, { 0, 1, 2, 4, 6, 7, 0, 0 },
    { 3, 4, 6, 7, 0, 0, 0, 0 }, { 0, 3, 4, 6, 7, 0, 0, 0 },
    { 1, 3, 4, 6, 7, 0, 0, 0 }, { 0, 1, 3, 4, 6, 7, 0, 0 },
    { 2, 3, 4, 6, 7, 0, 0, 0 }, { 0, 2, 3, 4, 6, 7, 0, 0 },
    { 1, 2, 3, 4, 6, 7, 0, 0 }, { 0, 1, 2, 3, 4, 6, 7, 0 },
    { 5, 6, 7, 0, 0, 0, 0, 0 }, { 0, 5, 6, 7, 0, 0, 0, 0 },
    { 1, 5, 6, 7, 0, 0, 0, 0 }, { 0, 1, 5, 6, 7, 0, 0, 0 },
    { 2, 5, 6, 7, 0, 0, 0, 0 }, { 0, 2, 5, 6, 7, 0, 0, 0 },
    { 1, 2, 5, 6, 7, 0, 0, 0 }, { 0, 1, 2, 5, 6, 7, 0, 0 },
    { 3, 5, 6, 7, 0, 0, 0, 0 }, { 0, 3, 5, 6, 7, 0, 0, 0 },
    { 1, 3, 5, 6, 7, 0, 0, 0 }, { 0, 1, 3, 5, 6, 7, 0, 0 },
    { 2, 3, 5, 6, 7, 0, 0, 0 }, { 0, 2, 3, 5, 6, 7, 0, 0 },
    { 1, 2, 3, 5, 6, 7, 0, 0 }, { 0, 1, 2, 3, 5, 6, 7, 0 },
    { 4, 5, 6, 7, 0, 0, 0, 0 }, { 0, 4, 5, 6, 7, 0, 0, 0 },
    { 1, 4, 5, 6, 7, 0, 0, 0 }, { 0, 1, 4, 5, 6, 7, 0, 0 },
    { 2, 4, 5, 6, 7, 0, 0, 0 }, { 0, 2, 4, 5, 6, 7, 0, 0 },
    { 1, 2, 4, 5, 6, 7, 0, 0 }, { 0, 1, 2, 4, 5, 6, 7, 0 },
    { 3, 4, 5, 6, 7, 0, 0, 0 }, { 0, 3, 4, 5, 6, 7, 0, 0 },
    { 1, 3, 4, 5, 6, 7, 0, 0 }, { 0, 1, 3, 4, 5, 6, 7, 0 },
    { 2, 3, 4, 5, 6, 7, 0, 0 }, { 0, 2, 3, 4, 5, 6, 7, 0 },
    { 1, 2, 3, 4, 5, 6, 7, 0 }, { 0, 1, 2, 3, 4, 5, 6, 7 },
};

int ama_dilithium_rej_uniform_avx2(int32_t *out, size_t outlen,
                                    const uint8_t *buf, size_t buflen) {
    size_t ctr = 0;
    size_t pos = 0;

    /* Two byte-extraction shuffle masks for _mm_shuffle_epi8.
     *
     * shuf_lo processes bytes [0..11] of the low 16-byte load, yielding
     * 4 int32 lanes (one per 3-byte triple, high byte zero).  shuf_hi
     * processes bytes [4..15] of a 16-byte load that overlaps the low
     * load by 4 bytes — i.e. we load (buf + pos + 8) rather than
     * (buf + pos + 12), so the second load's tail (byte offset 15)
     * aligns with the last byte of the 24-byte window (buf[pos + 23]).
     *
     * The overlapping-load layout is deliberately chosen to avoid an
     * out-of-bounds read: the loop guard only proves pos + 24 <= buflen,
     * so the naive "_mm_loadu_si128(buf + pos + 12)" reads bytes
     * [pos + 12 .. pos + 27] — 4 bytes past end.  On a heap buffer
     * sized exactly to buflen ending near a page boundary, that can
     * segfault; on our internal x4 callers it was merely reading stack
     * tails of neighbouring SHAKE-stream slots.  Both are fixed by
     * reading from buf + pos + 8 and picking up the high-half triples
     * from the upper 12 bytes of that vector. */
    const __m128i shuf_lo = _mm_setr_epi8(
        0,  1,  2, -1,
        3,  4,  5, -1,
        6,  7,  8, -1,
        9, 10, 11, -1);
    const __m128i shuf_hi = _mm_setr_epi8(
         4,  5,  6, -1,
         7,  8,  9, -1,
        10, 11, 12, -1,
        13, 14, 15, -1);

    const __m256i mask23 = _mm256_set1_epi32(0x007FFFFF);
    const __m256i q_vec  = _mm256_set1_epi32(DILITHIUM_Q);

    /* Main AVX2 loop: process 24 bytes per iteration, produce up to 8
     * candidate int32 samples.  Require at least 8 output slots so the
     * unaligned _mm256_storeu_si256 never writes past end; any residual
     * shortfall is mopped up by the scalar tail below. */
    while (pos + 24 <= buflen && ctr + 8 <= outlen) {
        /* Both 16-byte loads are provably within [pos, pos + 24): the
         * low load covers [pos + 0, pos + 16), the high load covers
         * [pos + 8, pos + 24).  The 4-byte overlap (offsets 8..11 of
         * the low load = offsets 0..3 of the high load) is ignored by
         * shuf_hi (which starts at byte offset 4). */
        __m128i lo_bytes = _mm_loadu_si128((const __m128i *)(buf + pos));
        __m128i hi_bytes = _mm_loadu_si128((const __m128i *)(buf + pos + 8));
        __m128i lo_vals  = _mm_shuffle_epi8(lo_bytes, shuf_lo);
        __m128i hi_vals  = _mm_shuffle_epi8(hi_bytes, shuf_hi);
        /* Cast + inserti128 rather than _mm256_setr_m128i: the latter is a
         * compiler macro that GCC/Clang ship via <immintrin.h> but MSVC's
         * <immintrin.h> does not always expose, so the portable form keeps
         * Windows + clang-cl builds green. */
        __m256i vals     = _mm256_castsi128_si256(lo_vals);
        vals             = _mm256_inserti128_si256(vals, hi_vals, 1);

        /* Mask to 23 bits (top bit of the 3-byte triple is ignored). */
        vals = _mm256_and_si256(vals, mask23);

        /* valid_mask = (vals < DILITHIUM_Q) ? 0xFFFFFFFF : 0 per lane.
         * Note _mm256_cmpgt_epi32 is signed GT; vals are in [0..2^23-1]
         * and DILITHIUM_Q = 8380417 < 2^23, both positive — no signed-
         * comparison ambiguity. */
        __m256i valid = _mm256_cmpgt_epi32(q_vec, vals);

        /* Reduce to 8-bit scalar mask. */
        int m = _mm256_movemask_ps(_mm256_castsi256_ps(valid));

        /* Compact accepted lanes to the front via per-mask permutation. */
        __m256i idx      = _mm256_loadu_si256((const __m256i *)rej_compaction_lut[m]);
        __m256i compact  = _mm256_permutevar8x32_epi32(vals, idx);

        /* Store 8 int32 (only the first popcount(m) are "live"); the
         * next iteration / tail will overwrite the trailing slots. */
        _mm256_storeu_si256((__m256i *)(out + ctr), compact);

        ctr += (size_t)ama_popcount_u32((uint32_t)m);
        pos += 24;
    }

    /* Scalar tail: fewer than 24 bytes left, or within 8 slots of the
     * output cap. */
    while (pos + 3 <= buflen && ctr < outlen) {
        uint32_t t = ((uint32_t)buf[pos]) |
                     ((uint32_t)buf[pos + 1] << 8) |
                     ((uint32_t)buf[pos + 2] << 16);
        t &= 0x7FFFFF;
        pos += 3;
        if (t < (uint32_t)DILITHIUM_Q) {
            out[ctr++] = (int32_t)t;
        }
    }

    return (int)ctr;
}

#else
typedef int ama_dilithium_avx2_not_available;
#endif /* __x86_64__ */
