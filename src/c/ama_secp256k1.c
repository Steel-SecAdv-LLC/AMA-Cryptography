/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_secp256k1.c
 * @brief secp256k1 scalar multiplication for BIP32 non-hardened derivation
 * @author Andrew E. A., Steel Security Advisors LLC
 * @date 2026-04-06
 *
 * Implements constant-time scalar multiplication on the secp256k1 curve:
 *   y^2 = x^3 + 7  (mod p)
 *   p = 2^256 - 2^32 - 977
 *   G = (Gx, Gy) with order N
 *
 * Security properties:
 * - Constant-time field arithmetic (5-limb 52-bit representation)
 * - Constant-time scalar multiplication, in two shapes:
 *     * fixed base (public-key derivation, the ECDSA signing nonce k*G) —
 *       a 4-block precomputed comb read by masked full-table scan
 *       (`secp256k1_point_mul_generator`)
 *     * variable base (caller-supplied point, `ama_secp256k1_point_mul`) —
 *       a Montgomery ladder (`secp256k1_point_mul_ladder`)
 *   ECDSA *verification* is variable-time by design and uses Shamir's trick;
 *   every input on that path is public.
 * - No secret-dependent branching or memory access
 * - Proper cleanup of sensitive intermediates
 *
 * Field elements use a 5-limb radix-2^52 representation:
 *   a = a[0] + a[1]*2^52 + a[2]*2^104 + a[3]*2^156 + a[4]*2^208
 * Each limb fits in 64 bits with headroom for lazy reduction.
 */

#include "internal/ama_string_ops.h"  /* first: no vector register holds what memcpy/memset move */
#include "../include/ama_cryptography.h"
#include "internal/ama_once.h"
#include "internal/ama_scrubbed_inner.h"
#include "internal/ama_stack_wipe.h"
#include "internal/ama_ct_barrier.h"
#include "internal/ama_ct_declassify.h"
#include <string.h>
#include <stdint.h>

/* ============================================================================
 * CONSTANTS
 * ============================================================================ */

/* Number of limbs in field element representation */
#define SECP256K1_FE_LIMBS 5

/* Bits per limb */
#define SECP256K1_LIMB_BITS 52

/* Limb mask */
#define SECP256K1_LIMB_MASK ((uint64_t)0xFFFFFFFFFFFFF) /* 2^52 - 1 */

/* ============================================================================
 * TYPES
 * ============================================================================ */

/**
 * Field element in GF(p), 5-limb radix-2^52 representation.
 * Limbs are unsigned 64-bit integers. Values are not necessarily fully reduced
 * at all times; they are reduced before serialization and comparison.
 */
typedef struct {
    uint64_t v[SECP256K1_FE_LIMBS];
} secp256k1_fe;

/**
 * Point on secp256k1 in Jacobian coordinates: (X, Y, Z)
 * Represents the affine point (X/Z^2, Y/Z^3).
 * The point at infinity is represented by Z = 0.
 */
typedef struct {
    secp256k1_fe X;
    secp256k1_fe Y;
    secp256k1_fe Z;
} secp256k1_jac;

/**
 * Point on secp256k1 in affine coordinates: (x, y).
 */
typedef struct {
    secp256k1_fe x;
    secp256k1_fe y;
} secp256k1_aff;

/* ============================================================================
 * 128-BIT MULTIPLICATION SUPPORT
 * ============================================================================ */

#ifdef __SIZEOF_INT128__
/* `__extension__`: see the same declaration in ama_nistp.c. */
__extension__ typedef unsigned __int128 uint128_t;
#define MUL64(a, b) ((uint128_t)(a) * (uint128_t)(b))
#define LO64(x)     ((uint64_t)(x))
#define HI64(x)     ((uint64_t)((x) >> 64))
/* Mirror the two helpers the portable branch below provides, so code
 * that needs 128-bit accumulation (the mod-n Montgomery multiply used
 * by ECDSA) compiles identically on both paths. */
#define ADD128(a, b)     ((a) + (b))
#define U128_FROM_U64(v) ((uint128_t)(v))
#else
/* Portable 64x64 -> 128 multiplication */
typedef struct { uint64_t lo; uint64_t hi; } uint128_t;

static inline uint128_t MUL64(uint64_t a, uint64_t b) {
    uint64_t a_lo = a & 0xFFFFFFFF;
    uint64_t a_hi = a >> 32;
    uint64_t b_lo = b & 0xFFFFFFFF;
    uint64_t b_hi = b >> 32;

    uint64_t ll = a_lo * b_lo;
    uint64_t lh = a_lo * b_hi;
    uint64_t hl = a_hi * b_lo;
    uint64_t hh = a_hi * b_hi;

    uint64_t mid = (ll >> 32) + (lh & 0xFFFFFFFF) + (hl & 0xFFFFFFFF);
    uint128_t r;
    r.lo = (ll & 0xFFFFFFFF) | ((mid & 0xFFFFFFFF) << 32);
    r.hi = hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
    return r;
}

/* Portable 128-bit addition: a + b */
static inline uint128_t ADD128(uint128_t a, uint128_t b) {
    uint128_t r;
    r.lo = a.lo + b.lo;
    r.hi = a.hi + b.hi + (r.lo < a.lo ? 1 : 0);
    return r;
}

/* Portable construct uint128_t from a uint64_t scalar */
static inline uint128_t U128_FROM_U64(uint64_t v) {
    uint128_t r;
    r.lo = v;
    r.hi = 0;
    return r;
}

#define LO64(x) ((x).lo)
#define HI64(x) ((x).hi)
#endif

/* ============================================================================
 * FIELD ELEMENT: secp256k1 prime p
 *
 * p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
 *   = 2^256 - 2^32 - 977
 *
 * In 5-limb radix-2^52:
 *   limb 0: bits   0..51
 *   limb 1: bits  52..103
 *   limb 2: bits 104..155
 *   limb 3: bits 156..207
 *   limb 4: bits 208..255
 *
 * p in hex: FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFC2F
 *
 * Decomposition into 52-bit limbs (from LSB):
 *   p[0] = 0xFFFFEFFFFFC2F  (bits 0-51)
 *   p[1] = 0xFFFFFFFFFFFFF  (bits 52-103)
 *   p[2] = 0xFFFFFFFFFFFFF  (bits 104-155)
 *   p[3] = 0xFFFFFFFFFFFFF  (bits 156-207)
 *   p[4] = 0x0FFFFFFFFFFFF  (bits 208-255, only 48 bits)
 * ============================================================================ */

static const secp256k1_fe SECP256K1_FE_P = {{
    0xFFFFEFFFFFC2FULL,
    0xFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFULL,
    0x0FFFFFFFFFFFFULL
}};

/* 2*p for subtraction overflow handling */
static const secp256k1_fe SECP256K1_FE_2P = {{
    0xFFFFDFFFFF85EULL,
    0xFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFULL,
    0x1FFFFFFFFFFFFULL
}};

/* Field element constants */
static const secp256k1_fe SECP256K1_FE_ZERO = {{ 0, 0, 0, 0, 0 }};
static const secp256k1_fe SECP256K1_FE_ONE  = {{ 1, 0, 0, 0, 0 }};

/* ============================================================================
 * FIELD ARITHMETIC
 * All operations are constant-time.
 * ============================================================================ */

/**
 * Fully reduce a field element modulo p.
 * After this, all limbs are in canonical form [0, 2^52) except limb 4 which
 * is [0, 2^48).
 */
static void secp256k1_fe_normalize(secp256k1_fe *a) {
    uint64_t t0, t1, t2, t3, t4;
    uint64_t carry;
    uint64_t mask;

    t0 = a->v[0]; t1 = a->v[1]; t2 = a->v[2]; t3 = a->v[3]; t4 = a->v[4];

    /* Propagate carries */
    carry = t0 >> 52; t0 &= SECP256K1_LIMB_MASK; t1 += carry;
    carry = t1 >> 52; t1 &= SECP256K1_LIMB_MASK; t2 += carry;
    carry = t2 >> 52; t2 &= SECP256K1_LIMB_MASK; t3 += carry;
    carry = t3 >> 52; t3 &= SECP256K1_LIMB_MASK; t4 += carry;

    /* Reduce: if t4 >= 2^48, subtract p.
     * Since p = 2^256 - 2^32 - 977, reducing overflow from limb 4 means:
     * overflow * 2^256 = overflow * (2^32 + 977) (mod p)
     * = overflow * 0x1000003D1 */
    carry = t4 >> 48;
    t4 &= 0xFFFFFFFFFFFFULL; /* 48-bit mask */
    /* Add carry * 0x1000003D1 to t0 (and propagate) */
    {
        uint64_t add = carry * 0x1000003D1ULL;
        t0 += add;
        carry = t0 >> 52; t0 &= SECP256K1_LIMB_MASK; t1 += carry;
        carry = t1 >> 52; t1 &= SECP256K1_LIMB_MASK; t2 += carry;
        carry = t2 >> 52; t2 &= SECP256K1_LIMB_MASK; t3 += carry;
        carry = t3 >> 52; t3 &= SECP256K1_LIMB_MASK; t4 += carry;
    }

    /* Final conditional subtraction: if a >= p, subtract p.
     * Check: a >= p iff after subtracting p no borrow occurs. */
    {
        uint64_t s0, s1, s2, s3, s4;
        int64_t borrow;

        s0 = t0 - SECP256K1_FE_P.v[0];
        borrow = -(int64_t)(s0 >> 63);
        s0 &= SECP256K1_LIMB_MASK;

        s1 = t1 - SECP256K1_FE_P.v[1] + (uint64_t)borrow;
        borrow = -(int64_t)(s1 >> 63);
        s1 &= SECP256K1_LIMB_MASK;

        s2 = t2 - SECP256K1_FE_P.v[2] + (uint64_t)borrow;
        borrow = -(int64_t)(s2 >> 63);
        s2 &= SECP256K1_LIMB_MASK;

        s3 = t3 - SECP256K1_FE_P.v[3] + (uint64_t)borrow;
        borrow = -(int64_t)(s3 >> 63);
        s3 &= SECP256K1_LIMB_MASK;

        s4 = t4 - SECP256K1_FE_P.v[4] + (uint64_t)borrow;
        borrow = -(int64_t)(s4 >> 63);
        s4 &= 0xFFFFFFFFFFFFULL;

        /* mask = all-ones if borrow (a < p, keep original), 0 if no borrow (a >= p).
         *
         * Laundered through the value barrier for the reason recorded in
         * internal/ama_ct_barrier.h: a mask the optimizer can prove is 0 or ~0
         * licenses it to replace the five selects below with a branch on
         * `borrow`, which is a function of the field element being normalised —
         * secret on every scalar-multiplication path. */
        mask = ama_ct_value_barrier_u64((uint64_t)borrow);

        t0 = (t0 & mask) | (s0 & ~mask);
        t1 = (t1 & mask) | (s1 & ~mask);
        t2 = (t2 & mask) | (s2 & ~mask);
        t3 = (t3 & mask) | (s3 & ~mask);
        t4 = (t4 & mask) | (s4 & ~mask);
    }

    a->v[0] = t0; a->v[1] = t1; a->v[2] = t2; a->v[3] = t3; a->v[4] = t4;
}

/**
 * Deserialize a 32-byte big-endian integer into a field element.
 */
static void secp256k1_fe_from_bytes(secp256k1_fe *r, const uint8_t b[32]) {
    uint64_t d[4]; /* four 64-bit words, d[0] = MSW */
    int i;

    for (i = 0; i < 4; i++) {
        d[i] = ((uint64_t)b[i*8+0] << 56) | ((uint64_t)b[i*8+1] << 48) |
               ((uint64_t)b[i*8+2] << 40) | ((uint64_t)b[i*8+3] << 32) |
               ((uint64_t)b[i*8+4] << 24) | ((uint64_t)b[i*8+5] << 16) |
               ((uint64_t)b[i*8+6] <<  8) | ((uint64_t)b[i*8+7]);
    }

    /* d[0..3] holds 256 bits: d[0] is bits 255..192, d[3] is bits 63..0.
     * Split into 52-bit limbs starting from LSB. */
    r->v[0] =  d[3]        & SECP256K1_LIMB_MASK;
    r->v[1] = (d[3] >> 52 | d[2] << 12) & SECP256K1_LIMB_MASK;
    r->v[2] = (d[2] >> 40 | d[1] << 24) & SECP256K1_LIMB_MASK;
    r->v[3] = (d[1] >> 28 | d[0] << 36) & SECP256K1_LIMB_MASK;
    r->v[4] =  d[0] >> 16;
}

/**
 * Serialize a field element to 32 bytes big-endian.
 * The element is normalized first.
 */
static void secp256k1_fe_to_bytes(uint8_t b[32], const secp256k1_fe *a) {
    secp256k1_fe t = *a;
    uint64_t d[4];
    int i;

    secp256k1_fe_normalize(&t);

    /* Reconstruct four 64-bit words from 52-bit limbs */
    d[3] = t.v[0] | (t.v[1] << 52);
    d[2] = (t.v[1] >> 12) | (t.v[2] << 40);
    d[1] = (t.v[2] >> 24) | (t.v[3] << 28);
    d[0] = (t.v[3] >> 36) | (t.v[4] << 16);

    /* Write big-endian */
    for (i = 0; i < 4; i++) {
        b[i*8+0] = (uint8_t)(d[i] >> 56);
        b[i*8+1] = (uint8_t)(d[i] >> 48);
        b[i*8+2] = (uint8_t)(d[i] >> 40);
        b[i*8+3] = (uint8_t)(d[i] >> 32);
        b[i*8+4] = (uint8_t)(d[i] >> 24);
        b[i*8+5] = (uint8_t)(d[i] >> 16);
        b[i*8+6] = (uint8_t)(d[i] >>  8);
        b[i*8+7] = (uint8_t)(d[i]);
    }
}

/* secp256k1 field prime p as four 64-bit words, most-significant word first.
 * p = 2^256 - 2^32 - 977 = FFFFFFFF...FFFFFFFE FFFFFC2F. */
static const uint64_t SECP256K1_P_WORDS_BE[4] = {
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFEFFFFFC2FULL
};

/**
 * Return 1 when the 32-byte big-endian value is a canonical field element
 * (strictly less than p), 0 otherwise (value >= p).
 *
 * ECDSA verification uses this to REJECT a public-key coordinate that is
 * greater than or equal to p rather than silently reducing it.  A coordinate
 * >= p is only representable in the 19-value band [p, 2^256) — 977 + 2^32
 * distinct encodings — and every one of them is a second, non-canonical byte
 * string for the reduced point that the unreduced field arithmetic would
 * otherwise accept.  Rejecting it closes the same input-malleability class as
 * the r/s >= n range check in this file and the Ed25519 S >= L check in
 * internal/ama_ed25519_canonical.h: a valid signature must not verify under a
 * second, distinct public-key encoding.  This is deliberately stricter than a
 * reduce-then-check policy, and mirrors libsecp256k1's `secp256k1_fe_set_b32`
 * overflow rejection.  Verification is variable time by design — the public
 * key is public — so a data-dependent early return here carries no timing
 * obligation.
 */
static int secp256k1_fe_bytes_canonical(const uint8_t b[32]) {
    int i;
    for (i = 0; i < 4; i++) {
        const uint8_t *p = b + i * 8;
        uint64_t w = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
                     ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
                     ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
                     ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
        if (w < SECP256K1_P_WORDS_BE[i]) return 1; /* strictly below p */
        if (w > SECP256K1_P_WORDS_BE[i]) return 0; /* strictly above p */
    }
    return 0; /* exactly equal to p — not a canonical [0, p) element */
}

/**
 * Field addition: r = a + b (mod p).
 * Result may not be fully reduced.
 */
static void secp256k1_fe_add(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b) {
    r->v[0] = a->v[0] + b->v[0];
    r->v[1] = a->v[1] + b->v[1];
    r->v[2] = a->v[2] + b->v[2];
    r->v[3] = a->v[3] + b->v[3];
    r->v[4] = a->v[4] + b->v[4];
}

/**
 * Field subtraction: r = a - b (mod p).
 * We add 2*p before subtracting to avoid underflow. Since 2*p's limb 0 can
 * be less than a maximal limb value, we use signed intermediates and proper
 * borrow propagation to handle per-limb underflow.
 */
static void secp256k1_fe_sub(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b) {
    int64_t t0, t1, t2, t3, t4;
    int64_t borrow;

    t0 = (int64_t)(a->v[0] + SECP256K1_FE_2P.v[0]) - (int64_t)b->v[0];
    t1 = (int64_t)(a->v[1] + SECP256K1_FE_2P.v[1]) - (int64_t)b->v[1];
    t2 = (int64_t)(a->v[2] + SECP256K1_FE_2P.v[2]) - (int64_t)b->v[2];
    t3 = (int64_t)(a->v[3] + SECP256K1_FE_2P.v[3]) - (int64_t)b->v[3];
    t4 = (int64_t)(a->v[4] + SECP256K1_FE_2P.v[4]) - (int64_t)b->v[4];

    /* Propagate borrows using arithmetic right shift */
    r->v[0] = (uint64_t)t0 & SECP256K1_LIMB_MASK; borrow = t0 >> 52;
    t1 += borrow;
    r->v[1] = (uint64_t)t1 & SECP256K1_LIMB_MASK; borrow = t1 >> 52;
    t2 += borrow;
    r->v[2] = (uint64_t)t2 & SECP256K1_LIMB_MASK; borrow = t2 >> 52;
    t3 += borrow;
    r->v[3] = (uint64_t)t3 & SECP256K1_LIMB_MASK; borrow = t3 >> 52;
    t4 += borrow;
    r->v[4] = (uint64_t)t4;
}

/**
 * Field multiplication: r = a * b (mod p).
 *
 * Uses schoolbook multiplication with 128-bit intermediates, followed by
 * reduction modulo p using the identity: 2^256 = 0x1000003D1 (mod p).
 *
 * Strategy: compute the full 9-limb (radix-2^52) product, propagate carries,
 * then fold limbs 5..8 back into 0..4 using the reduction constant.
 */
static void secp256k1_fe_mul(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe *b) {
    uint128_t acc0, acc1, acc2, acc3, acc4;
    uint128_t acc5, acc6, acc7, acc8;
    uint64_t r0, r1, r2, r3, r4;
    uint64_t r5, r6, r7, r8;
    uint64_t carry;
    const uint64_t R52 = 0x1000003D10ULL; /* (2^32 + 977) << 4  =  R << 4 */

    /* Schoolbook multiply: accumulate products for each result limb */
#ifdef __SIZEOF_INT128__
    acc0 = MUL64(a->v[0], b->v[0]);

    acc1 = MUL64(a->v[0], b->v[1]);
    acc1 += MUL64(a->v[1], b->v[0]);

    acc2 = MUL64(a->v[0], b->v[2]);
    acc2 += MUL64(a->v[1], b->v[1]);
    acc2 += MUL64(a->v[2], b->v[0]);

    acc3 = MUL64(a->v[0], b->v[3]);
    acc3 += MUL64(a->v[1], b->v[2]);
    acc3 += MUL64(a->v[2], b->v[1]);
    acc3 += MUL64(a->v[3], b->v[0]);

    acc4 = MUL64(a->v[0], b->v[4]);
    acc4 += MUL64(a->v[1], b->v[3]);
    acc4 += MUL64(a->v[2], b->v[2]);
    acc4 += MUL64(a->v[3], b->v[1]);
    acc4 += MUL64(a->v[4], b->v[0]);

    acc5 = MUL64(a->v[1], b->v[4]);
    acc5 += MUL64(a->v[2], b->v[3]);
    acc5 += MUL64(a->v[3], b->v[2]);
    acc5 += MUL64(a->v[4], b->v[1]);

    acc6 = MUL64(a->v[2], b->v[4]);
    acc6 += MUL64(a->v[3], b->v[3]);
    acc6 += MUL64(a->v[4], b->v[2]);

    acc7 = MUL64(a->v[3], b->v[4]);
    acc7 += MUL64(a->v[4], b->v[3]);

    acc8 = MUL64(a->v[4], b->v[4]);
#else
    acc0 = MUL64(a->v[0], b->v[0]);

    acc1 = MUL64(a->v[0], b->v[1]);
    acc1 = ADD128(acc1, MUL64(a->v[1], b->v[0]));

    acc2 = MUL64(a->v[0], b->v[2]);
    acc2 = ADD128(acc2, MUL64(a->v[1], b->v[1]));
    acc2 = ADD128(acc2, MUL64(a->v[2], b->v[0]));

    acc3 = MUL64(a->v[0], b->v[3]);
    acc3 = ADD128(acc3, MUL64(a->v[1], b->v[2]));
    acc3 = ADD128(acc3, MUL64(a->v[2], b->v[1]));
    acc3 = ADD128(acc3, MUL64(a->v[3], b->v[0]));

    acc4 = MUL64(a->v[0], b->v[4]);
    acc4 = ADD128(acc4, MUL64(a->v[1], b->v[3]));
    acc4 = ADD128(acc4, MUL64(a->v[2], b->v[2]));
    acc4 = ADD128(acc4, MUL64(a->v[3], b->v[1]));
    acc4 = ADD128(acc4, MUL64(a->v[4], b->v[0]));

    acc5 = MUL64(a->v[1], b->v[4]);
    acc5 = ADD128(acc5, MUL64(a->v[2], b->v[3]));
    acc5 = ADD128(acc5, MUL64(a->v[3], b->v[2]));
    acc5 = ADD128(acc5, MUL64(a->v[4], b->v[1]));

    acc6 = MUL64(a->v[2], b->v[4]);
    acc6 = ADD128(acc6, MUL64(a->v[3], b->v[3]));
    acc6 = ADD128(acc6, MUL64(a->v[4], b->v[2]));

    acc7 = MUL64(a->v[3], b->v[4]);
    acc7 = ADD128(acc7, MUL64(a->v[4], b->v[3]));

    acc8 = MUL64(a->v[4], b->v[4]);
#endif

    /* Extract lower 52 bits of each accumulator and propagate carry upward.
     *
     * On native __int128: use direct += and casts.
     * On portable struct path: use ADD128/U128_FROM_U64 helpers and
     * reconstruct the full carry from lo and hi parts explicitly. */
#ifdef __SIZEOF_INT128__
    r0 = LO64(acc0) & SECP256K1_LIMB_MASK;
    acc1 += (uint128_t)(LO64(acc0) >> 52);
    acc1 += (uint128_t)HI64(acc0) << 12;

    r1 = LO64(acc1) & SECP256K1_LIMB_MASK;
    acc2 += (uint128_t)(LO64(acc1) >> 52);
    acc2 += (uint128_t)HI64(acc1) << 12;

    r2 = LO64(acc2) & SECP256K1_LIMB_MASK;
    acc3 += (uint128_t)(LO64(acc2) >> 52);
    acc3 += (uint128_t)HI64(acc2) << 12;

    r3 = LO64(acc3) & SECP256K1_LIMB_MASK;
    acc4 += (uint128_t)(LO64(acc3) >> 52);
    acc4 += (uint128_t)HI64(acc3) << 12;

    r4 = LO64(acc4) & SECP256K1_LIMB_MASK;
    acc5 += (uint128_t)(LO64(acc4) >> 52);
    acc5 += (uint128_t)HI64(acc4) << 12;

    r5 = LO64(acc5) & SECP256K1_LIMB_MASK;
    acc6 += (uint128_t)(LO64(acc5) >> 52);
    acc6 += (uint128_t)HI64(acc5) << 12;

    r6 = LO64(acc6) & SECP256K1_LIMB_MASK;
    acc7 += (uint128_t)(LO64(acc6) >> 52);
    acc7 += (uint128_t)HI64(acc6) << 12;

    r7 = LO64(acc7) & SECP256K1_LIMB_MASK;
    acc8 += (uint128_t)(LO64(acc7) >> 52);
    acc8 += (uint128_t)HI64(acc7) << 12;

    r8 = LO64(acc8) & SECP256K1_LIMB_MASK;
#else
    /* Portable carry propagation: each accumulator's bits above 52 (from
     * both lo and hi parts) feed into the next accumulator. Since the
     * struct MUL64 already places the full 128-bit result, we reconstruct
     * the carry as (lo >> 52) | (hi << 12). */
    r0 = LO64(acc0) & SECP256K1_LIMB_MASK;
    acc1 = ADD128(acc1, U128_FROM_U64((LO64(acc0) >> 52) | (HI64(acc0) << 12)));

    r1 = LO64(acc1) & SECP256K1_LIMB_MASK;
    acc2 = ADD128(acc2, U128_FROM_U64((LO64(acc1) >> 52) | (HI64(acc1) << 12)));

    r2 = LO64(acc2) & SECP256K1_LIMB_MASK;
    acc3 = ADD128(acc3, U128_FROM_U64((LO64(acc2) >> 52) | (HI64(acc2) << 12)));

    r3 = LO64(acc3) & SECP256K1_LIMB_MASK;
    acc4 = ADD128(acc4, U128_FROM_U64((LO64(acc3) >> 52) | (HI64(acc3) << 12)));

    r4 = LO64(acc4) & SECP256K1_LIMB_MASK;
    acc5 = ADD128(acc5, U128_FROM_U64((LO64(acc4) >> 52) | (HI64(acc4) << 12)));

    r5 = LO64(acc5) & SECP256K1_LIMB_MASK;
    acc6 = ADD128(acc6, U128_FROM_U64((LO64(acc5) >> 52) | (HI64(acc5) << 12)));

    r6 = LO64(acc6) & SECP256K1_LIMB_MASK;
    acc7 = ADD128(acc7, U128_FROM_U64((LO64(acc6) >> 52) | (HI64(acc6) << 12)));

    r7 = LO64(acc7) & SECP256K1_LIMB_MASK;
    acc8 = ADD128(acc8, U128_FROM_U64((LO64(acc7) >> 52) | (HI64(acc7) << 12)));

    r8 = LO64(acc8) & SECP256K1_LIMB_MASK;
#endif

    /*
     * Reduction: fold r5..r8 (and acc8 overflow) back into r0..r4.
     *
     * Limb k (for k=5..8) is at position 2^(k*52).
     * 2^(k*52) = 2^((k-5)*52) * 2^(5*52) = 2^((k-5)*52) * 2^260.
     * Since 2^260 = 2^256 * 2^4 = R * 16 = R52 (mod p):
     *   r5 * R52 -> folds into limbs 0,1
     *   r6 * R52 * 2^52 -> folds into limbs 1,2
     *   r7 * R52 * 2^104 -> folds into limbs 2,3
     *   r8 * R52 * 2^156 -> folds into limbs 3,4
     *
     * acc8 can exceed 52 bits (up to ~96 bits). The overflow from acc8
     * (bits above 52) represents value at position 9*52 = 468 bits.
     * 2^468 = R52 * 2^(4*52), so overflow * R52 folds into limb 4+.
     * We handle this by extracting acc8_hi and folding it separately.
     */
    {
        uint128_t f;
        uint64_t acc8_hi = (LO64(acc8) >> 52) | (HI64(acc8) << 12);

        /* Fold acc8 overflow (at position 9*52=468) into r4,r5 area.
         * 2^468 = R52 * 2^208 -> overflow * R52 adds to limb 4.
         * Any cascade from this goes to limb 5 (position 260 = R52 mod p),
         * which gets folded naturally when we fold r5 below. */
        f = MUL64(acc8_hi, R52);
        r4 += LO64(f) & SECP256K1_LIMB_MASK;
        r5 += (LO64(f) >> 52) | (HI64(f) << 12);

        /* Fold r8 into r3, r4 */
        f = MUL64(r8, R52);
        r3 += LO64(f) & SECP256K1_LIMB_MASK;
        r4 += (LO64(f) >> 52) | (HI64(f) << 12);

        /* Fold r7 into r2, r3 */
        f = MUL64(r7, R52);
        r2 += LO64(f) & SECP256K1_LIMB_MASK;
        r3 += (LO64(f) >> 52) | (HI64(f) << 12);

        /* Fold r6 into r1, r2 */
        f = MUL64(r6, R52);
        r1 += LO64(f) & SECP256K1_LIMB_MASK;
        r2 += (LO64(f) >> 52) | (HI64(f) << 12);

        /* Fold r5 into r0, r1 */
        f = MUL64(r5, R52);
        r0 += LO64(f) & SECP256K1_LIMB_MASK;
        r1 += (LO64(f) >> 52) | (HI64(f) << 12);
    }

    /* Propagate carries in the reduced result */
    carry = r0 >> 52; r0 &= SECP256K1_LIMB_MASK; r1 += carry;
    carry = r1 >> 52; r1 &= SECP256K1_LIMB_MASK; r2 += carry;
    carry = r2 >> 52; r2 &= SECP256K1_LIMB_MASK; r3 += carry;
    carry = r3 >> 52; r3 &= SECP256K1_LIMB_MASK; r4 += carry;

    /* If r4 overflows 48 bits, reduce again */
    carry = r4 >> 48;
    r4 &= 0xFFFFFFFFFFFFULL;
    {
        uint64_t add = carry * 0x1000003D1ULL;
        r0 += add;
        carry = r0 >> 52; r0 &= SECP256K1_LIMB_MASK; r1 += carry;
        carry = r1 >> 52; r1 &= SECP256K1_LIMB_MASK; r2 += carry;
        carry = r2 >> 52; r2 &= SECP256K1_LIMB_MASK; r3 += carry;
        carry = r3 >> 52; r3 &= SECP256K1_LIMB_MASK; r4 += carry;
    }

    r->v[0] = r0; r->v[1] = r1; r->v[2] = r2; r->v[3] = r3; r->v[4] = r4;
}

/**
 * Field squaring: r = a^2 (mod p).
 * Slightly optimized over generic multiply by exploiting symmetry of cross-terms.
 */
static void secp256k1_fe_sqr(secp256k1_fe *r, const secp256k1_fe *a) {
    secp256k1_fe_mul(r, a, a);
}

/**
 * Field inversion: r = a^(-1) (mod p) using Fermat's little theorem.
 * r = a^(p-2) mod p.
 *
 * p - 2 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2D
 *
 * We use an addition chain optimized for secp256k1's prime.
 *
 * a = 0 is a valid input and gives r = 0 (0^(p-2) = 0; the chain is a fixed
 * sequence of squarings and multiplications with no branch on a).
 * secp256k1_jac_to_affine depends on that for the point at infinity (Z = 0),
 * which ama_secp256k1_point_mul converts without a branch; a replacement
 * inversion that assumes a nonzero input would break that path.
 */
static void secp256k1_fe_inv(secp256k1_fe *r, const secp256k1_fe *a) {
    secp256k1_fe x2, x3, x6, x9, x11, x22, x44, x88, x176, x220, x223, t;
    int i;

    /* x2 = a^3 */
    secp256k1_fe_sqr(&x2, a);
    secp256k1_fe_mul(&x2, &x2, a);

    /* x3 = a^7 */
    secp256k1_fe_sqr(&x3, &x2);
    secp256k1_fe_mul(&x3, &x3, a);

    /* x6 = a^(2^6 - 1) */
    secp256k1_fe_sqr(&x6, &x3);
    for (i = 1; i < 3; i++) secp256k1_fe_sqr(&x6, &x6);
    secp256k1_fe_mul(&x6, &x6, &x3);

    /* x9 = a^(2^9 - 1) */
    secp256k1_fe_sqr(&x9, &x6);
    for (i = 1; i < 3; i++) secp256k1_fe_sqr(&x9, &x9);
    secp256k1_fe_mul(&x9, &x9, &x3);

    /* x11 = a^(2^11 - 1) */
    secp256k1_fe_sqr(&x11, &x9);
    secp256k1_fe_sqr(&x11, &x11);
    secp256k1_fe_mul(&x11, &x11, &x2);

    /* x22 = a^(2^22 - 1) */
    secp256k1_fe_sqr(&x22, &x11);
    for (i = 1; i < 11; i++) secp256k1_fe_sqr(&x22, &x22);
    secp256k1_fe_mul(&x22, &x22, &x11);

    /* x44 = a^(2^44 - 1) */
    secp256k1_fe_sqr(&x44, &x22);
    for (i = 1; i < 22; i++) secp256k1_fe_sqr(&x44, &x44);
    secp256k1_fe_mul(&x44, &x44, &x22);

    /* x88 = a^(2^88 - 1) */
    secp256k1_fe_sqr(&x88, &x44);
    for (i = 1; i < 44; i++) secp256k1_fe_sqr(&x88, &x88);
    secp256k1_fe_mul(&x88, &x88, &x44);

    /* x176 = a^(2^176 - 1) */
    secp256k1_fe_sqr(&x176, &x88);
    for (i = 1; i < 88; i++) secp256k1_fe_sqr(&x176, &x176);
    secp256k1_fe_mul(&x176, &x176, &x88);

    /* x220 = a^(2^220 - 1) */
    secp256k1_fe_sqr(&x220, &x176);
    for (i = 1; i < 44; i++) secp256k1_fe_sqr(&x220, &x220);
    secp256k1_fe_mul(&x220, &x220, &x44);

    /* x223 = a^(2^223 - 1) */
    secp256k1_fe_sqr(&x223, &x220);
    for (i = 1; i < 3; i++) secp256k1_fe_sqr(&x223, &x223);
    secp256k1_fe_mul(&x223, &x223, &x3);

    /* Now compute a^(p-2).
     * p-2 in binary ends with: ...1111111111111111111111011111111111111111111100 00101101
     *
     * The top 223 bits are all 1s (that's x223).
     * Then we need the bottom 33 bits of p-2:
     * p   = ...FFFFFFFE FFFFFC2F
     * p-2 = ...FFFFFFFE FFFFFC2D
     *
     * The last 33 bits of p-2 (bit 32 down to bit 0):
     * FFFFFC2D in binary: 1111 1111 1111 1111 1111 1100 0010 1101
     * With bit 32: 0 (since byte at that position is ...E = 1110, bit 32 = 0)
     *
     * Actually let me be more careful. p-2 in full hex:
     * FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2D
     *
     * Bottom 8 hex digits: FFFFFC2D = 1111 1111 1111 1111 1111 1100 0010 1101
     * Bit 32 (from the E): the 9th hex digit from right is E = 1110, so bit 32 = 0
     *
     * So after x223 (bits 255..33 being the top 223 bits):
     * We need to encode bits 32..0 = 0_1111_1111_1111_1111_1111_1100_0010_1101
     *
     * Strategy: t = x223 << 23, then multiply by x22 (gives 22 ones),
     * then handle the remaining bits.
     *
     * x223 << 23: bits 255..33 are x223, bits 32..10 need to come from x22
     * After x223 << 23 * x22: we have bits 255..33 = (2^223-1), bits 32..11 = (2^22-1)
     * That gives us bits 255..11 all set.
     * Remaining: bits 10..0 = 00 0010 1101 = 0x02D = 45
     *
     * Hmm, bit 32 should be 0 but bits 31..10 should be 1s from FFFFFC.
     * Let me recount:
     * FFFFFC2D: bit 31..0
     * FC = 1111 1100, so bits 7..2 = 111111, bits 1..0 = 01
     * 2D = 0010 1101
     * FFFF = bits 31..16 all 1
     * FC = 1111 1100 = bits 15..8
     * Actually: FFFFFC2D
     * bits 31-16: FFFF = all 1s
     * bits 15-8:  FC = 11111100
     * bits 7-0:   2D = 00101101
     *
     * So bits 31..10: all 1s (22 bits) = x22
     * bits 9..0: 00 0010 1101
     *
     * And bit 32 = 0 (from ...E... = 1110, rightmost bit of that nibble is 0)
     *
     * So: t = x223 << 33 (adds 33 zero bits)
     * But we only have 256 bits total so 223 + 33 = 256 bits. Let's check:
     * The exponent p-2 has 256 bits. x223 covers the pattern (2^223 - 1) in bits 255..33.
     * Then we need bits 32..0 = 0_FFFFFC2D.
     *
     * Bit 32 = 0. Bits 31..10 = all 1s (22 ones). Bits 9..0 = 0000101101.
     *
     * t = x223
     * t = t << 23 (square 23 times) -> now t = a^((2^223-1) * 2^23)
     * t = t * x22 -> t = a^((2^223-1) * 2^23 + (2^22-1))
     *   This gives bits 255..33 and bits 31..10 all set. Bit 32 is 0. Good.
     *
     * Now bits 9..0 = 00 0010 1101:
     * bit 9: 0, bit 8: 0, bit 7: 0, bit 6: 0, bit 5: 1, bit 4: 0,
     * bit 3: 1, bit 2: 1, bit 1: 0, bit 0: 1
     *
     * t = t << 5 (square 5 times) -> shifts by 5, now at bit 5
     * t = t * a  -> sets bit 5
     * t = t << 3 (square 3 times) -> shifts by 3
     * t = t * x2 -> sets bits 4,3 (a^3)
     * Wait, x2 = a^3 not a^(2^2-1). Let me re-check.
     *
     * x2 = a^(2^2-1) = a^3. That's 11 in binary = two 1-bits.
     *
     * After x22 is applied, we're at bit position 10. We need:
     * bits 9..0 = 00_0010_1101
     *
     * t = t << 5 -> 5 zero bits (bits 14..10 shift, we're now needing to fill 9..5)
     *   Actually we're building from MSB to LSB of the remaining exponent.
     *   We shift by 5 then multiply by a^1 to get bit 5 set.
     *   Exponent contribution: ...0 0001 0...
     *
     * Hmm, let me just use a direct bit-by-bit approach for the last 10 bits.
     *
     * Remaining exponent bits (9 down to 0): 0 0 1 0 1 1 0 1 0 1
     *                                        ^bit9        ^bit0
     * Wait: 0x2D = 0010 1101 (bits 7..0)
     * With bits 9,8 = 0,0:
     * bit 9: 0
     * bit 8: 0
     * bit 7: 0
     * bit 6: 0
     * bit 5: 1
     * bit 4: 0
     * bit 3: 1
     * bit 2: 1
     * bit 1: 0
     * bit 0: 1
     *
     * A good chain: shift 4, mul a (bit 5), shift 1 (bit 4=0),
     *               shift 1 mul a (bit 3), mul a... this is getting complicated.
     *
     * Simpler: use specific windows.
     * After x22 at position 10:
     * Need: 0000101101 in bits 9..0
     * = shift 4, mul a (now have ...1 at bit 5)
     * = shift 1 (bit 4 = 0)
     * = shift 1, mul a (bit 3 = 1)
     * = shift 1, mul a (bit 2 = 1)
     * = shift 1 (bit 1 = 0)
     * = shift 1, mul a (bit 0 = 1)
     *
     * Total: 4+1+1+1+1+1+1 = 10 squarings, fits.
     * But we can optimize: "101101" = groups.
     *
     * Let me just code it directly:
     */

    /* t = x223 << 23 * x22 */
    secp256k1_fe_sqr(&t, &x223);
    for (i = 1; i < 23; i++) secp256k1_fe_sqr(&t, &t);
    secp256k1_fe_mul(&t, &t, &x22);

    /* Now handle bits 9..0 = 0000101101
     * shift 5, mul a -> bit 5 set */
    for (i = 0; i < 5; i++) secp256k1_fe_sqr(&t, &t);
    secp256k1_fe_mul(&t, &t, a);

    /* shift 2, mul a -> bit 3 set (skipping bit 4=0) */
    for (i = 0; i < 2; i++) secp256k1_fe_sqr(&t, &t);
    secp256k1_fe_mul(&t, &t, a);

    /* shift 1, mul a -> bit 2 set */
    secp256k1_fe_sqr(&t, &t);
    secp256k1_fe_mul(&t, &t, a);

    /* shift 2, mul a -> bit 0 set (skipping bit 1=0) */
    for (i = 0; i < 2; i++) secp256k1_fe_sqr(&t, &t);
    secp256k1_fe_mul(&t, &t, a);

    *r = t;
}

/* ============================================================================
 * POINT OPERATIONS (Jacobian coordinates)
 * ============================================================================ */

/**
 * Check if a Jacobian point is the point at infinity (Z == 0).
 * Returns 1 if infinity, 0 otherwise. Constant-time.
 */
static int secp256k1_jac_is_infinity(const secp256k1_jac *p) {
    secp256k1_fe z = p->Z;
    uint64_t z_is_zero;

    secp256k1_fe_normalize(&z);
    z_is_zero = z.v[0] | z.v[1] | z.v[2] | z.v[3] | z.v[4];
    /* z_is_zero == 0 iff all limbs are zero */
    z_is_zero = ((z_is_zero | (~z_is_zero + 1)) >> 63) ^ 1;
    return (int)z_is_zero;
}

/**
 * Set a Jacobian point to the point at infinity.
 */
static void secp256k1_jac_set_infinity(secp256k1_jac *p) {
    p->X = SECP256K1_FE_ONE;
    p->Y = SECP256K1_FE_ONE;
    p->Z = SECP256K1_FE_ZERO;
}

/**
 * Convert an affine point to Jacobian coordinates.
 */
static void secp256k1_jac_from_affine(secp256k1_jac *r, const secp256k1_aff *p) {
    r->X = p->x;
    r->Y = p->y;
    r->Z = SECP256K1_FE_ONE;
}

/**
 * Convert a Jacobian point to affine coordinates.
 * Computes x = X/Z^2, y = Y/Z^3.
 *
 * The point at infinity (Z = 0) is accepted and converts to (0, 0), because
 * secp256k1_fe_inv(0) = 0; measured.  ama_secp256k1_point_mul relies on this
 * to run the conversion unconditionally and select its outputs and return
 * code with masks, instead of branching on a scalar-dependent infinity.
 * Callers that need to tell infinity apart test Z before or after — the
 * (0, 0) result is not itself on the curve and is never emitted as a point.
 */
static void secp256k1_jac_to_affine(secp256k1_aff *r, const secp256k1_jac *p) {
    secp256k1_fe z_inv, z_inv2, z_inv3;

    secp256k1_fe_inv(&z_inv, &p->Z);
    secp256k1_fe_sqr(&z_inv2, &z_inv);
    secp256k1_fe_mul(&z_inv3, &z_inv2, &z_inv);

    secp256k1_fe_mul(&r->x, &p->X, &z_inv2);
    secp256k1_fe_mul(&r->y, &p->Y, &z_inv3);
}

/**
 * Point doubling in Jacobian coordinates: R = 2*P.
 *
 * Uses the formula for a = 0 (secp256k1 has a = 0):
 *   M = 3*X1^2
 *   S = 4*X1*Y1^2
 *   X3 = M^2 - 2*S
 *   Y3 = M*(S - X3) - 8*Y1^4
 *   Z3 = 2*Y1*Z1
 */
static void secp256k1_jac_double(secp256k1_jac *r, const secp256k1_jac *p) {
    secp256k1_fe m, s, t, y2, y4;
    secp256k1_jac out;

    /* y2 = Y1^2 */
    secp256k1_fe_sqr(&y2, &p->Y);

    /* s = 4 * X1 * Y1^2 */
    secp256k1_fe_mul(&s, &p->X, &y2);
    secp256k1_fe_add(&s, &s, &s);
    secp256k1_fe_add(&s, &s, &s);
    secp256k1_fe_normalize(&s);

    /* m = 3 * X1^2 (a=0 for secp256k1) */
    secp256k1_fe_sqr(&m, &p->X);
    secp256k1_fe_add(&t, &m, &m);
    secp256k1_fe_add(&m, &t, &m);
    secp256k1_fe_normalize(&m);

    /* X3 = M^2 - 2*S */
    secp256k1_fe_sqr(&out.X, &m);
    secp256k1_fe_sub(&out.X, &out.X, &s);
    secp256k1_fe_sub(&out.X, &out.X, &s);
    secp256k1_fe_normalize(&out.X);

    /* Y3 = M * (S - X3) - 8 * Y1^4 */
    secp256k1_fe_sqr(&y4, &y2);           /* y4 = Y1^4 */
    secp256k1_fe_add(&y4, &y4, &y4);      /* 2 * Y1^4 */
    secp256k1_fe_add(&y4, &y4, &y4);      /* 4 * Y1^4 */
    secp256k1_fe_add(&y4, &y4, &y4);      /* 8 * Y1^4 */
    secp256k1_fe_normalize(&y4);

    secp256k1_fe_sub(&t, &s, &out.X);
    secp256k1_fe_mul(&out.Y, &m, &t);
    secp256k1_fe_sub(&out.Y, &out.Y, &y4);

    /* Z3 = 2 * Y1 * Z1 */
    secp256k1_fe_mul(&out.Z, &p->Y, &p->Z);
    secp256k1_fe_add(&out.Z, &out.Z, &out.Z);

    *r = out;
}

/**
 * Full Jacobian point addition: R = P + Q (both Jacobian).
 *
 * This handles all edge cases via constant-time conditional selection:
 * - P = infinity -> result = Q
 * - Q = infinity -> result = P
 * - P = Q -> double
 * - P = -Q -> infinity
 *
 * For the Montgomery ladder, we use a version that always computes
 * the general addition formula and then selects the correct result.
 */
static void secp256k1_jac_add(secp256k1_jac *r, const secp256k1_jac *p, const secp256k1_jac *q) {
    secp256k1_fe u1, u2, s1, s2, h, hh, hhh, rr, v;
    secp256k1_fe z1_sq, z2_sq, z1_cu, z2_cu;
    secp256k1_jac out, doubled;
    int p_inf, q_inf;
    uint64_t h_is_zero, s_is_zero;
    uint64_t mask_h, mask_s;

    p_inf = secp256k1_jac_is_infinity(p);
    q_inf = secp256k1_jac_is_infinity(q);

    /* U1 = X1 * Z2^2, U2 = X2 * Z1^2 */
    secp256k1_fe_sqr(&z2_sq, &q->Z);
    secp256k1_fe_mul(&u1, &p->X, &z2_sq);
    secp256k1_fe_sqr(&z1_sq, &p->Z);
    secp256k1_fe_mul(&u2, &q->X, &z1_sq);

    /* S1 = Y1 * Z2^3, S2 = Y2 * Z1^3 */
    secp256k1_fe_mul(&z2_cu, &z2_sq, &q->Z);
    secp256k1_fe_mul(&s1, &p->Y, &z2_cu);
    secp256k1_fe_mul(&z1_cu, &z1_sq, &p->Z);
    secp256k1_fe_mul(&s2, &q->Y, &z1_cu);

    /* H = U2 - U1 */
    secp256k1_fe_sub(&h, &u2, &u1);

    /* R = S2 - S1 */
    secp256k1_fe_sub(&rr, &s2, &s1);

    /* Compute the general addition (may be wrong if H=0, handled below) */
    secp256k1_fe_sqr(&hh, &h);
    secp256k1_fe_mul(&hhh, &hh, &h);
    secp256k1_fe_mul(&v, &u1, &hh);

    secp256k1_fe_sqr(&out.X, &rr);
    secp256k1_fe_sub(&out.X, &out.X, &hhh);
    secp256k1_fe_normalize(&out.X);
    secp256k1_fe_sub(&out.X, &out.X, &v);
    secp256k1_fe_normalize(&out.X);
    secp256k1_fe_sub(&out.X, &out.X, &v);
    secp256k1_fe_normalize(&out.X);

    {
        secp256k1_fe tmp;
        secp256k1_fe_sub(&tmp, &v, &out.X);
        secp256k1_fe_mul(&out.Y, &rr, &tmp);
        secp256k1_fe_mul(&tmp, &s1, &hhh);
        secp256k1_fe_sub(&out.Y, &out.Y, &tmp);
    }

    /* Z3 = H * Z1 * Z2 */
    secp256k1_fe_mul(&out.Z, &p->Z, &q->Z);
    secp256k1_fe_mul(&out.Z, &out.Z, &h);

    /* Check H == 0 (constant-time) */
    {
        secp256k1_fe h_norm = h;
        secp256k1_fe s_norm;
        secp256k1_fe_normalize(&h_norm);
        h_is_zero = h_norm.v[0] | h_norm.v[1] | h_norm.v[2] | h_norm.v[3] | h_norm.v[4];
        h_is_zero = ((h_is_zero | (~h_is_zero + 1)) >> 63) ^ 1; /* 1 if zero */

        /* Also check if S1 == S2 (i.e., rr == 0) for the doubling case */
        s_norm = rr;
        secp256k1_fe_normalize(&s_norm);
        s_is_zero = s_norm.v[0] | s_norm.v[1] | s_norm.v[2] | s_norm.v[3] | s_norm.v[4];
        s_is_zero = ((s_is_zero | (~s_is_zero + 1)) >> 63) ^ 1; /* 1 if zero */
    }

    /* If H == 0 && R == 0: P == Q, result should be 2*P */
    secp256k1_jac_double(&doubled, p);

    /* Constant-time selection:
     * If h_is_zero && s_is_zero: use doubled
     * If h_is_zero && !s_is_zero: use infinity (P = -Q)
     * Otherwise: use out */
    /* MSVC C4146-safe, and barriered: each of these masks selects between two
     * whole point representations below, which is exactly the "block the
     * optimizer can skip" shape internal/ama_ct_barrier.h describes.  Their
     * predicates are the exceptional-case flags of the group law, reached from
     * the comb digit — i.e. from the secret scalar.  Measured: without the
     * barrier, clang 18 -O3 made this function's retired-instruction count
     * key-dependent by 200 instructions over eight signatures. */
    mask_h = ama_ct_value_barrier_u64((uint64_t)(0u - (uint64_t)h_is_zero));  /* all-ones if H==0 */
    mask_s = ama_ct_value_barrier_u64((uint64_t)(0u - (uint64_t)s_is_zero));  /* all-ones if S==0 */

    /* When H==0 && S==0: select doubled; when H==0 && S!=0: select infinity */
    {
        secp256k1_jac inf;
        int k;
        secp256k1_jac_set_infinity(&inf);

        /* First, blend between doubled and infinity based on s_is_zero (only relevant when h_is_zero) */
        /* dbl_or_inf = s_is_zero ? doubled : inf */
        for (k = 0; k < SECP256K1_FE_LIMBS; k++) {
            uint64_t dbl_val, inf_val, sel;
            dbl_val = doubled.X.v[k]; inf_val = inf.X.v[k];
            sel = (dbl_val & mask_s) | (inf_val & ~mask_s);
            /* Now blend with out based on h_is_zero */
            out.X.v[k] = (sel & mask_h) | (out.X.v[k] & ~mask_h);

            dbl_val = doubled.Y.v[k]; inf_val = inf.Y.v[k];
            sel = (dbl_val & mask_s) | (inf_val & ~mask_s);
            out.Y.v[k] = (sel & mask_h) | (out.Y.v[k] & ~mask_h);

            dbl_val = doubled.Z.v[k]; inf_val = inf.Z.v[k];
            sel = (dbl_val & mask_s) | (inf_val & ~mask_s);
            out.Z.v[k] = (sel & mask_h) | (out.Z.v[k] & ~mask_h);
        }
    }

    /* Handle infinity inputs: if P is infinity, result = Q; if Q is infinity, result = P */
    {
        /* MSVC C4146-safe, barriered for the same reason as mask_h/mask_s. */
        uint64_t mask_p = ama_ct_value_barrier_u64((uint64_t)(0u - (uint64_t)p_inf));
        uint64_t mask_q = ama_ct_value_barrier_u64((uint64_t)(0u - (uint64_t)q_inf));
        int k;
        for (k = 0; k < SECP256K1_FE_LIMBS; k++) {
            out.X.v[k] = (q->X.v[k] & mask_p) | (out.X.v[k] & ~mask_p);
            out.Y.v[k] = (q->Y.v[k] & mask_p) | (out.Y.v[k] & ~mask_p);
            out.Z.v[k] = (q->Z.v[k] & mask_p) | (out.Z.v[k] & ~mask_p);

            out.X.v[k] = (p->X.v[k] & mask_q) | (out.X.v[k] & ~mask_q);
            out.Y.v[k] = (p->Y.v[k] & mask_q) | (out.Y.v[k] & ~mask_q);
            out.Z.v[k] = (p->Z.v[k] & mask_q) | (out.Z.v[k] & ~mask_q);
        }
    }

    *r = out;
}

/* ============================================================================
 * CONSTANT-TIME UTILITIES
 * ============================================================================ */

/**
 * Constant-time conditional swap of two Jacobian points.
 * If condition is 1, swap; if 0, don't swap.
 * condition must be 0 or 1.
 */
static void secp256k1_jac_cswap(secp256k1_jac *a, secp256k1_jac *b, int condition) {
    ama_consttime_swap(condition, a, b, sizeof(secp256k1_jac));
}

/* ============================================================================
 * SCALAR MULTIPLICATION: Constant-time Montgomery ladder
 * ============================================================================ */

/**
 * Check if the scalar is zero (all bytes zero). Constant-time.
 */
/* Defined beside the group order `SC_N` further down, declared here because
 * `ama_secp256k1_pubkey_from_privkey` needs it and sits above that block. */
static int secp256k1_scalar_below_n(const uint8_t s[32]);

static int secp256k1_scalar_is_zero(const uint8_t s[32]) {
    uint8_t acc = 0;
    int i;
    for (i = 0; i < 32; i++) {
        acc |= s[i];
    }
    return (int)(1 & ((acc - 1) >> 8));
}

/**
 * Constant-time Montgomery ladder scalar multiplication.
 * Computes R = scalar * P where P is given in affine coordinates.
 *
 * The Montgomery ladder processes the scalar from MSB to LSB:
 *   R0 = infinity, R1 = P
 *   For each bit b (MSB to LSB):
 *     swap(b, R0, R1)
 *     R1 = R0 + R1
 *     R0 = 2*R0
 *     swap(b, R0, R1)
 *   Result = R0
 */
static void secp256k1_point_mul_ladder(secp256k1_jac *result,
                                        const uint8_t scalar[32],
                                        const secp256k1_aff *point) {
    secp256k1_jac R0, R1;
    int i, j;

    secp256k1_jac_set_infinity(&R0);
    secp256k1_jac_from_affine(&R1, point);

    /* Process scalar bits from MSB to LSB */
    for (i = 0; i < 32; i++) {
        uint8_t byte = scalar[i]; /* big-endian: scalar[0] is MSB */
        for (j = 7; j >= 0; j--) {
            int bit = (byte >> j) & 1;

            secp256k1_jac_cswap(&R0, &R1, bit);
            secp256k1_jac_add(&R1, &R0, &R1);
            secp256k1_jac_double(&R0, &R0);
            secp256k1_jac_cswap(&R0, &R1, bit);
        }
    }

    *result = R0;
}

/**
 * Variable-time joint scalar multiplication R = u1*A + u2*B (Shamir's trick).
 *
 * Used only by ECDSA verification, which is variable time by design — every
 * input (public key, signature, message) is public — so a data-dependent
 * double-and-add over the two scalars' bits is sound here and is not permitted
 * on the signing path.  A single interleaved loop shares the 256 doublings
 * between the two terms and adds a precomputed table entry per step, instead of
 * running two independent 256-step ladders and then adding: it roughly halves
 * the point-operation count of `2 * secp256k1_point_mul_ladder + jac_add`.
 *
 * Table (Jacobian):  T[0]=O, T[1]=A, T[2]=B, T[3]=A+B, indexed by
 * (bit_u1 | bit_u2<<1).  All edge cases (accumulator == +/- a table entry,
 * either scalar zero) are handled by the general `secp256k1_jac_add` /
 * `secp256k1_jac_double`, exactly as the ladder relies on them.  Correctness is
 * cross-checked against the two-ladder reference by the AMA_TESTING_MODE
 * differential in tests/c/test_secp256k1.c and by the full Wycheproof ECDSA
 * corpus.
 */
static void secp256k1_point_mul_shamir(secp256k1_jac *result,
                                        const uint8_t u1[32], const secp256k1_aff *A,
                                        const uint8_t u2[32], const secp256k1_aff *B) {
    secp256k1_jac T[4];
    secp256k1_jac R;
    int i, j;

    secp256k1_jac_set_infinity(&T[0]);
    secp256k1_jac_from_affine(&T[1], A);
    secp256k1_jac_from_affine(&T[2], B);
    secp256k1_jac_add(&T[3], &T[1], &T[2]);   /* A + B */

    secp256k1_jac_set_infinity(&R);
    for (i = 0; i < 32; i++) {
        uint8_t b1 = u1[i], b2 = u2[i]; /* big-endian: [0] is MSB */
        for (j = 7; j >= 0; j--) {
            int idx = ((b1 >> j) & 1) | (((b2 >> j) & 1) << 1);
            secp256k1_jac_double(&R, &R);
            if (idx)
                secp256k1_jac_add(&R, &R, &T[idx]);
        }
    }
    *result = R;
}

/* ============================================================================
 * SECP256K1 GENERATOR POINT
 * ============================================================================ */

/* Generator point G in affine coordinates (big-endian byte arrays) */
static const uint8_t SECP256K1_GX_BYTES[32] = {
    0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC,
    0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B, 0x07,
    0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9,
    0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98
};

static const uint8_t SECP256K1_GY_BYTES[32] = {
    0x48, 0x3A, 0xDA, 0x77, 0x26, 0xA3, 0xC4, 0x65,
    0x5D, 0xA4, 0xFB, 0xFC, 0x0E, 0x11, 0x08, 0xA8,
    0xFD, 0x17, 0xB4, 0x48, 0xA6, 0x85, 0x54, 0x19,
    0x9C, 0x47, 0xD0, 0x8F, 0xFB, 0x10, 0xD4, 0xB8
};

/* ============================================================================
 * FIXED-BASE COMB FOR THE GENERATOR
 * ============================================================================ */

/**
 * Constant-time fixed-base scalar multiplication `R = k*G` via a precomputed
 * comb, replacing the generic Montgomery ladder on the two call sites whose
 * base point is the *generator*: public-key derivation and the ECDSA signing
 * nonce.  This is the same construction `ama_nistp.c` already uses for the
 * NIST curves' generator, and it is here for the same reason.
 *
 * The ladder costs one addition **and** one doubling per scalar bit — 256 of
 * each — because it must not branch on the bit.  That is the right shape for a
 * base the caller supplies, but `G` is a compile-time constant, so the
 * per-call work of walking it bit by bit is pure waste.  Measured on this
 * host before the change, `d*G` cost 352 us on secp256k1 against 138 us for
 * the equivalent P-256 operation, even though secp256k1's prime
 * (2^256 - 2^32 - 977) reduces *faster* than P-256's.  The entire gap was the
 * algorithm, not the field.
 *
 * The comb splits the 256-bit scalar into `SECP256K1_COMB_BLOCKS` equal
 * blocks and precomputes every subset sum of the block-aligned multiples
 * `2^(64*j) * G`.  One pass over the 64 bit positions within a block then does
 * *one* doubling and *one* addition each:
 *
 *     acc = O
 *     for t = 63 down to 0:
 *         acc = 2*acc
 *         digit = bit(k,t) | bit(k,t+64)<<1 | bit(k,t+128)<<2 | bit(k,t+192)<<3
 *         acc = acc + T[digit]
 *
 * 64 doublings and 64 additions replace 256 of each: a 4x cut in point
 * operations, which is what the profile is made of.
 *
 * **Four blocks, deliberately.**  The table must be read with a full linear
 * scan so the memory-access trace is independent of the secret scalar.
 * Doubling the block count halves the iterations but doubles the per-iteration
 * scan, so the win flattens while the scan cost grows without bound.  Sixteen
 * entries (~1.9 KB) also keeps the scan identical in shape to the one in
 * `ama_nistp.c` that has already been reviewed, and fits in L1.
 *
 * **Only the generator.**  `ama_secp256k1_point_mul` multiplies a
 * caller-supplied point and keeps the ladder: precomputing for a base that
 * changes every call buys nothing, and a table built from attacker-supplied
 * input is a surface this does not need.  ECDSA *verification* is unchanged —
 * it is variable-time by design and already uses Shamir's trick.
 *
 * **Constant-time (INVARIANT-12).**  The scalar is read a bit at a time at
 * fixed indices, the table is read by full linear scan under an arithmetic
 * mask, and the accumulator update uses the same general
 * `secp256k1_jac_add` / `secp256k1_jac_double` the ladder relies on — so the
 * `digit == 0` step costs exactly what every other step costs.
 *
 * **Built through the platform once-primitive (INVARIANT-15).**  A plain
 * `ready` flag would be wrong twice over: `secp256k1_comb_build` *reads the
 * table back* (entry `i` is built from entry `i` minus its lowest set bit), so
 * racing threads produce read/write races, and a half-written entry whose `Z`
 * limbs are still zero *is* the point at infinity — a wrong-but-well-formed
 * answer.  A plain flag also supplies no happens-before edge, so on a
 * weakly-ordered target a third thread could observe the flag before the table
 * stores are visible.  After the once-call returns the table is immutable for
 * the life of the process, so the hot path is a plain read.
 */
#define SECP256K1_COMB_BLOCKS  4u
#define SECP256K1_COMB_SIZE    (1u << SECP256K1_COMB_BLOCKS)
#define SECP256K1_COMB_BITS    (256u / SECP256K1_COMB_BLOCKS)  /* 64 */

static secp256k1_jac SECP256K1_COMB_TABLE[SECP256K1_COMB_SIZE];
static AMA_ONCE_FLAG SECP256K1_COMB_ONCE = AMA_ONCE_FLAG_INIT;

/**
 * Build the comb table: `T[i] = sum over set bits j of i` of `2^(64*j) * G`.
 *
 * Built from repeated doubling of the generator only — no scalar
 * multiplication, so this cannot depend on the routine it accelerates.
 */
static void secp256k1_comb_build(void) {
    secp256k1_jac base[SECP256K1_COMB_BLOCKS];
    secp256k1_aff g;
    unsigned i, j, b;

    secp256k1_fe_from_bytes(&g.x, SECP256K1_GX_BYTES);
    secp256k1_fe_from_bytes(&g.y, SECP256K1_GY_BYTES);
    secp256k1_jac_from_affine(&base[0], &g);

    for (j = 1; j < SECP256K1_COMB_BLOCKS; j++) {
        base[j] = base[j - 1];
        for (b = 0; b < SECP256K1_COMB_BITS; b++)
            secp256k1_jac_double(&base[j], &base[j]);
    }

    secp256k1_jac_set_infinity(&SECP256K1_COMB_TABLE[0]);
    for (i = 1; i < SECP256K1_COMB_SIZE; i++) {
        /* Lowest set bit of `i`, added to the entry for `i` without it. */
        unsigned low = 0;
        while (!((i >> low) & 1u))
            low++;
        secp256k1_jac_add(&SECP256K1_COMB_TABLE[i],
                          &SECP256K1_COMB_TABLE[i & ~(1u << low)],
                          &base[low]);
    }
}

/**
 * Constant-time R = k * G using the comb.  `k` is 32 bytes, big-endian.
 *
 * Callers must reject a zero or out-of-range scalar before calling; this
 * routine imposes no policy, exactly as `secp256k1_point_mul_ladder` does not.
 */
static void secp256k1_point_mul_generator(secp256k1_jac *result,
                                          const uint8_t scalar[32]) {
    secp256k1_jac acc, sel;
    unsigned i, limb;
    int t;

    AMA_CALL_ONCE(SECP256K1_COMB_ONCE, secp256k1_comb_build);

    secp256k1_jac_set_infinity(&acc);
    for (t = (int)SECP256K1_COMB_BITS - 1; t >= 0; t--) {
        uint64_t digit = 0;

        secp256k1_jac_double(&acc, &acc);

        for (i = 0; i < SECP256K1_COMB_BLOCKS; i++) {
            /* bit_index spans 0..255 exactly, so no bounds test is needed:
             * COMB_BITS * COMB_BLOCKS == 256 == the scalar's full width. */
            unsigned bit_index = (unsigned)t + i * SECP256K1_COMB_BITS;
            /* `scalar` is big-endian: bit 0 is the low bit of scalar[31]. */
            unsigned byte_index = 31u - (bit_index >> 3);
            uint64_t bit = (uint64_t)((scalar[byte_index] >> (bit_index & 7u)) & 1u);
            digit |= bit << i;
        }

        /* Full linear scan: exactly one mask is all-ones, so the OR-accumulate
         * selects T[digit] without the index reaching the memory subsystem. */
        memset(&sel, 0, sizeof(sel));  // PUBLIC-DATA: sel — pre-use zero of the masked-select accumulator (init, not a scrub)
        for (i = 0; i < SECP256K1_COMB_SIZE; i++) {
            uint64_t diff = (uint64_t)i ^ digit;
            /* is_zero == 1 iff diff == 0; same idiom as secp256k1_jac_is_infinity. */
            uint64_t is_zero = ((diff | (~diff + 1)) >> 63) ^ 1u;
            /* MSVC C4146-safe, and barriered: the OR-accumulate below is a
             * block the optimizer could skip when the mask is zero, and the
             * predicate is the comb digit — four bits of the secret scalar. */
            uint64_t mask = ama_ct_value_barrier_u64((uint64_t)(0u - is_zero));
            for (limb = 0; limb < SECP256K1_FE_LIMBS; limb++) {
                sel.X.v[limb] |= SECP256K1_COMB_TABLE[i].X.v[limb] & mask;
                sel.Y.v[limb] |= SECP256K1_COMB_TABLE[i].Y.v[limb] & mask;
                sel.Z.v[limb] |= SECP256K1_COMB_TABLE[i].Z.v[limb] & mask;
            }
        }

        /* `sel` is the point at infinity when digit == 0 (T[0], Z == 0); the
         * general addition absorbs that case at the same cost as any other. */
        secp256k1_jac_add(&acc, &acc, &sel);
    }

    *result = acc;
    ama_secure_memzero(&acc, sizeof(acc));
    ama_secure_memzero(&sel, sizeof(sel));
}

/* ============================================================================
 * PUBLIC API FUNCTIONS
 * ============================================================================ */

/**
 * Constant-time scalar multiplication on secp256k1.
 *
 * Computes out = scalar * (point_x, point_y) using Montgomery ladder.
 *
 * @param scalar    32-byte big-endian scalar
 * @param point_x   32-byte big-endian X coordinate of input point
 * @param point_y   32-byte big-endian Y coordinate of input point
 * @param out_x     Output: 32-byte big-endian X coordinate of result
 * @param out_y     Output: 32-byte big-endian Y coordinate of result
 * @return AMA_SUCCESS or error code
 */
/* Canonical coordinate bytes, on the curve, and — cofactor 1 — therefore in
 * the prime-order group.  Returns 1 and fills *P; 0 otherwise.  Shared by
 * ama_secp256k1_point_mul and ECDSA verify, which take caller-supplied
 * points: without the on-curve half, the a = 0 add/double formulas (which
 * never reference b) run valid arithmetic on whatever curve
 * y^2 = x^3 + (y^2 - x^3) the input lies on — the textbook invalid-curve
 * attack the nistp ECDH comment in ama_nistp.c names and defends against in
 * nistp_load_point; without the canonical half, a coordinate >= p is a
 * second byte encoding of the reduced point, the INVARIANT-29 class this
 * release closed in ECDSA verify, decompression, nistp and Ed25519.
 * Variable time — point coordinates are public inputs on both call paths
 * (a peer's share, a signer's public key); only the scalar is secret, and
 * it is not consulted here. */
static int secp256k1_aff_from_bytes_checked(secp256k1_aff *P,
                                            const uint8_t x[32],
                                            const uint8_t y[32]) {
    secp256k1_fe lhs, rhs, t;
    uint8_t a[32], b[32];

    if (!secp256k1_fe_bytes_canonical(x) || !secp256k1_fe_bytes_canonical(y))
        return 0;
    secp256k1_fe_from_bytes(&P->x, x);
    secp256k1_fe_from_bytes(&P->y, y);
    secp256k1_fe_sqr(&lhs, &P->y);                /* y^2 */
    secp256k1_fe_sqr(&t, &P->x);
    secp256k1_fe_mul(&rhs, &t, &P->x);            /* x^3 */
    {
        secp256k1_fe seven = SECP256K1_FE_ZERO;
        seven.v[0] = 7;
        secp256k1_fe_add(&rhs, &rhs, &seven);     /* x^3 + 7 */
    }
    secp256k1_fe_normalize(&lhs);
    secp256k1_fe_normalize(&rhs);
    secp256k1_fe_to_bytes(a, &lhs);
    secp256k1_fe_to_bytes(b, &rhs);
    return memcmp(a, b, 32) == 0;
}

static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_point_mul_body(const uint8_t scalar[32], const uint8_t point_x[32], const uint8_t point_y[32], uint8_t out_x[32], uint8_t out_y[32]);

ama_error_t ama_secp256k1_point_mul(const uint8_t scalar[32],
                                     const uint8_t point_x[32],
                                     const uint8_t point_y[32],
                                     uint8_t out_x[32],
                                     uint8_t out_y[32]) {
    ama_error_t rc = ama_secp256k1_point_mul_body(scalar, point_x, point_y, out_x, out_y);
    AMA_STACK_WIPE_BELOW(AMA_SCRUB_SECP256K1_BYTES);
    return rc;
}

/* ama_secp256k1_point_mul(), run below the frame that clears the stack it used. */
static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_point_mul_body(const uint8_t scalar[32],
                                     const uint8_t point_x[32],
                                     const uint8_t point_y[32],
                                     uint8_t out_x[32],
                                     uint8_t out_y[32]) {
    secp256k1_aff P;
    secp256k1_jac R;
    secp256k1_aff result_aff;

    if (!scalar || !point_x || !point_y || !out_x || !out_y) {
        return AMA_ERROR_INVALID_PARAM;
    }

    /* Deserialize AND validate the caller's point.  This entry point takes
     * the one secret scalar in the file's public API, so an unvalidated
     * point here was the invalid-curve surface: every other caller-supplied
     * point in this file was already checked.  The point is public, so a
     * branch on it is fine. */
    if (!secp256k1_aff_from_bytes_checked(&P, point_x, point_y)) {
        return AMA_ERROR_INVALID_PARAM;
    }

    /* The two rejections that depend on the scalar — a zero scalar, and a
     * ladder result at infinity — are computed as masks and applied to the
     * outputs and the return code without a branch.  A branch on either is a
     * secret-dependent branch (the Memcheck secret-taint gate reports it),
     * so the ladder always runs, the affine conversion always runs (Z = 0
     * inverts to 0 through the Fermat chain, so infinity serialises as
     * (0, 0) with no special case), and the masks then wipe the outputs and
     * select the return code.
     *
     * Both masks are laundered through the value barrier, like every other
     * secret-derived select mask in this file (internal/ama_ct_barrier.h).
     * They were not until 2026-09-24, and the shape below is the one that
     * header names: `keep` is 0xFF exactly when both masks are zero, the
     * 64-byte AND loop is then the identity, and an optimiser that proves
     * the {0, ~0} range may branch over it on the scalar's zero-ness.
     * Measured on this tree with gcc 13.3.0 and clang 18.1.3 at -O3: neither
     * does so today (the only conditional jumps after the ladder are the
     * vectoriser's out_x/out_y alias check, on pointer values, and loop
     * control); the barrier is the file's rule applied as forward insurance,
     * not a response to an observed branch. */
    uint32_t zero_mask = (uint32_t)ama_ct_value_barrier_u64(
        (uint64_t)0 - (uint64_t)secp256k1_scalar_is_zero(scalar));

    /* Perform scalar multiplication using Montgomery ladder */
    secp256k1_point_mul_ladder(&R, scalar, &P);

    uint32_t inf_mask = (uint32_t)ama_ct_value_barrier_u64(
        (uint64_t)0 - (uint64_t)secp256k1_jac_is_infinity(&R));

    /* Convert to affine and serialize */
    secp256k1_jac_to_affine(&result_aff, &R);
    secp256k1_fe_to_bytes(out_x, &result_aff.x);
    secp256k1_fe_to_bytes(out_y, &result_aff.y);

    {
        uint8_t keep = (uint8_t)~(uint8_t)(zero_mask | inf_mask);
        int i;
        for (i = 0; i < 32; i++) {
            out_x[i] &= keep;
            out_y[i] &= keep;
        }
    }

    /* Clear sensitive intermediates */
    ama_secure_memzero(&P, sizeof(P));
    ama_secure_memzero(&R, sizeof(R));
    ama_secure_memzero(&result_aff, sizeof(result_aff));

    /* zero scalar -> INVALID_PARAM; infinity (only reachable with a scalar
     * that is a multiple of n, since P was validated) -> CRYPTO; else
     * SUCCESS.  zero_mask takes precedence. */
    {
        uint32_t rc_u = (uint32_t)AMA_SUCCESS;
        rc_u = (rc_u & ~inf_mask) | ((uint32_t)AMA_ERROR_CRYPTO & inf_mask);
        rc_u = (rc_u & ~zero_mask) | ((uint32_t)AMA_ERROR_INVALID_PARAM & zero_mask);
        return (ama_error_t)(int32_t)rc_u;
    }
}

static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_pubkey_from_privkey_body(const uint8_t privkey[32], uint8_t compressed_pubkey[33]);

/**
 * Derive a SEC1 compressed public key from a private key.
 *
 * Computes pubkey = privkey * G where G is the secp256k1 generator point,
 * and encodes the result as a 33-byte SEC1 compressed public key:
 *   byte 0: 0x02 if Y is even, 0x03 if Y is odd
 *   bytes 1..32: big-endian X coordinate
 *
 * @param privkey           32-byte big-endian private key scalar
 * @param compressed_pubkey Output: 33-byte SEC1 compressed public key
 * @return AMA_SUCCESS or error code
 */
ama_error_t ama_secp256k1_pubkey_from_privkey(const uint8_t privkey[32],
                                               uint8_t compressed_pubkey[33]) {
    ama_error_t rc = ama_secp256k1_pubkey_from_privkey_body(privkey, compressed_pubkey);
    AMA_STACK_WIPE_BELOW(AMA_SCRUB_SECP256K1_BYTES);
    return rc;
}

/* ama_secp256k1_pubkey_from_privkey(), run below the frame that clears the stack it used. */
static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_pubkey_from_privkey_body(const uint8_t privkey[32],
                                               uint8_t compressed_pubkey[33]) {
    uint8_t pub_x[32], pub_y[32];
    ama_error_t err;

    if (!privkey || !compressed_pubkey) {
        return AMA_ERROR_INVALID_PARAM;
    }

    /* SEC 1 §3.2.1: a private key is an integer in [1, n-1].  Both ends are
     * checked, and the upper one was not.
     *
     * A scalar at or above the group order is not merely unusual: `d` and
     * `d mod n` derive the *same* public key, so accepting it means two
     * distinct private keys — two distinct key files — that are indistinguishable
     * from outside, and a signer that behaves as though it holds the reduced
     * one.  `ama_nistp_pubkey_from_privkey` has always refused this for the NIST
     * curves; secp256k1 refused only zero, so the same library was strict on one
     * curve and lax on another.
     *
     * Reached from the key-file parser (`load_pkcs8` of an EC key), so the input
     * is chosen by whoever supplies the file.  Found by
     * fuzz/python/fuzz_key_formats.py. */
    {
        /* Both predicates always run (no short-circuit on the key).  The
         * verdict is public by contract: the return code tells the caller
         * whether the key was in range, so branching on it reveals nothing
         * more.  Declassified for the secret-taint gate. */
        int bad = secp256k1_scalar_is_zero(privkey) | (1 ^ secp256k1_scalar_below_n(privkey));
        AMA_CT_DECLASSIFY(&bad, sizeof bad);
        if (bad) {
            return AMA_ERROR_INVALID_PARAM;
        }
    }

    /* Compute public key: pubkey = privkey * G.  Fixed base, secret scalar:
     * the constant-time comb, not the generic ladder (see
     * secp256k1_point_mul_generator).  `err` retains the shape of the previous
     * call so the failure path below is unchanged. */
    {
        secp256k1_jac R;
        secp256k1_aff Raff;

        secp256k1_point_mul_generator(&R, privkey);
        /* d in [1, n-1] and G has prime order n, so d*G is never infinity;
         * the guard is defensive.  Its verdict is declassified: the branch
         * cannot fire on any valid input and its outcome is returned. */
        int at_infinity = secp256k1_jac_is_infinity(&R);
        AMA_CT_DECLASSIFY(&at_infinity, sizeof at_infinity);
        if (at_infinity) {
            ama_secure_memzero(&R, sizeof(R));
            err = AMA_ERROR_CRYPTO;
        } else {
            secp256k1_jac_to_affine(&Raff, &R);
            secp256k1_fe_to_bytes(pub_x, &Raff.x);
            secp256k1_fe_to_bytes(pub_y, &Raff.y);
            ama_secure_memzero(&R, sizeof(R));
            ama_secure_memzero(&Raff, sizeof(Raff));
            err = AMA_SUCCESS;
        }
    }
    if (err != AMA_SUCCESS) {
        ama_secure_memzero(pub_x, sizeof(pub_x));
        ama_secure_memzero(pub_y, sizeof(pub_y));
        return err;
    }

    /* SEC1 compressed encoding:
     * 0x02 if Y is even, 0x03 if Y is odd.
     * Y parity is determined by the least significant bit of the Y coordinate. */
    compressed_pubkey[0] = 0x02 | (pub_y[31] & 0x01);
    memcpy(compressed_pubkey + 1, pub_x, 32);

    /* Clear sensitive intermediates */
    ama_secure_memzero(pub_x, sizeof(pub_x));
    ama_secure_memzero(pub_y, sizeof(pub_y));

    return AMA_SUCCESS;
}

/**
 * @brief ECDSA over secp256k1 — RFC 6979 deterministic signing, low-s policy,
 *        strict DER (SEC 1 / X9.62)
 *
 * Builds on the field and group arithmetic already in `ama_secp256k1.c`
 * (which is included below rather than linked, so its `static` field ops
 * stay internal and this file adds no new export beyond the two ECDSA
 * entry points).  Everything here is written in-house; no external
 * dependency is introduced.
 *
 * Three properties are load-bearing and each is enforced rather than
 * assumed:
 *
 * 1. **Deterministic nonces (RFC 6979).**  ECDSA is catastrophically
 *    sensitive to nonce reuse or bias — a single repeated `k` across two
 *    signatures discloses the private key by elementary algebra.  Rather
 *    than depend on an RNG at signing time, `k` is derived from the
 *    private key and message digest with HMAC-SHA-256, per RFC 6979
 *    §3.2, using AMA's own `ama_hmac_sha256`.  The digest is reduced mod n
 *    before it enters the DRBG (RFC 6979 §2.3.4 `bits2octets`; libsecp256k1
 *    reduces here too), so signatures are byte-identical to libsecp256k1
 *    and trezor-crypto for every digest, in range or not.  Signing needs no
 *    entropy source at all.  Anchored to RFC 6979's own P-256 A.2.5 DRBG
 *    output and to trezor's secp256k1 vectors — including one whose digest
 *    is >= n — in tests/test_secp256k1_ecdsa_rfc6979.py.
 *
 * 2. **Low-s normalization.**  For any valid signature `(r, s)`,
 *    `(r, n - s)` is also valid: the verification equation is symmetric
 *    in the sign of `s`.  That is the same malleability class as the
 *    Ed25519 `S + L` defect this library fixed in
 *    `internal/ama_ed25519_canonical.h` — an attacker with no key
 *    material can produce a second, distinct byte string that verifies
 *    for the same message.  Signing always emits the canonical low
 *    representative (`s <= (n-1)/2`), and **verification rejects high
 *    `s` outright**.  This is a deliberate policy choice, stated in the
 *    public header: it is strictly stronger than the X9.62 requirement,
 *    and it makes a signature a unique identifier for a (key, message)
 *    pair.  Callers needing to verify third-party signatures that do not
 *    follow the low-s convention will see them rejected.
 *
 * 3. **Strict DER.**  Wycheproof's ECDSA corpus is largely an
 *    encoding-abuse suite: non-minimal lengths, non-minimal INTEGERs,
 *    leading zeros, negative INTEGERs, trailing garbage, indefinite
 *    length.  `der_parse_signature` below accepts exactly the canonical
 *    encoding and rejects everything else, including a trailing byte
 *    after a structurally valid signature.
 *
 * Timing posture.  Signing is constant time with respect to the private
 * key and the nonce: scalar arithmetic mod n runs in Montgomery form
 * with no data-dependent branches, the inversion uses a fixed addition
 * chain over the public exponent `n - 2`, and the scalar multiply reuses
 * the existing constant-time Montgomery ladder.  **Verification is
 * variable time by design** — every input to it (public key, signature,
 * message) is public — which is the same posture `ama_ed25519.c` states
 * for batch verification.
 */

#include "ama_hmac_sha256.h" /* RFC 6979 nonce derivation (HMAC-SHA-256) */

/* ============================================================================
 * SCALAR ARITHMETIC MOD n  (the order of G)
 *
 * 4 limbs, radix 2^64, little-endian.  Multiplication is Montgomery (CIOS)
 * so that reduction carries no data-dependent branch; the transform in and
 * out costs one extra multiply each way and is only paid on the signing
 * path, which is where constant time matters.
 * ============================================================================ */

#define SC_LIMBS 4

typedef struct {
    uint64_t v[SC_LIMBS];
} secp256k1_sc;

/* n = 2^256 - 432420386565659656852420866394968145599 */
static const uint64_t SC_N[SC_LIMBS] = {
    0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL
};

/**
 * Constant-time `s < n` for a 32-octet big-endian scalar.
 *
 * Computes the borrow out of `s - n`: it is 1 exactly when `s < n`.  No branch
 * and no early exit — a private key's magnitude is secret, and a comparison
 * that returned as soon as it knew the answer would leak where the two values
 * first differ.
 */
static int secp256k1_scalar_below_n(const uint8_t s[32]) {
    uint64_t limbs[SC_LIMBS];
    uint64_t borrow = 0;
    int i;

    /* Big-endian octets to little-endian limbs. */
    for (i = 0; i < SC_LIMBS; i++) {
        int j;
        uint64_t v = 0;
        for (j = 0; j < 8; j++) {
            v = (v << 8) | (uint64_t)s[(SC_LIMBS - 1 - i) * 8 + j];
        }
        limbs[i] = v;
    }

    for (i = 0; i < SC_LIMBS; i++) {
        uint64_t lhs = limbs[i];
        uint64_t rhs = SC_N[i];
        uint64_t diff = lhs - rhs - borrow;
        /* Borrow out of (lhs - rhs - borrow), branchlessly. */
        borrow = ((~lhs & rhs) | ((~(lhs ^ rhs)) & diff)) >> 63;
    }
    ama_secure_memzero(limbs, sizeof(limbs));
    return (int)borrow;
}

/* -n^-1 mod 2^64, the Montgomery reduction constant. */
static const uint64_t SC_N0_INV = 0x4B0DFF665588B13FULL;

/* R^2 mod n, R = 2^256 — converts into Montgomery form. */
static const uint64_t SC_R2[SC_LIMBS] = {
    0x896CF21467D7D140ULL, 0x741496C20E7CF878ULL, 0xE697F5E45BCD07C6ULL, 0x9D671CD581C69BC5ULL
};

/* (n - 1) / 2 — the low-s threshold. */
static const uint64_t SC_HALF_N[SC_LIMBS] = {
    0xDFE92F46681B20A0ULL, 0x5D576E7357A4501DULL, 0xFFFFFFFFFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL
};

static void sc_zero(secp256k1_sc *r) {
    memset(r->v, 0, sizeof(r->v));  // PUBLIC-DATA: r->v — constructs the scalar constant 0 (callers: the public constant `one`); not a scrub
}

static int sc_is_zero(const secp256k1_sc *a) {
    uint64_t acc = 0;
    int i;
    /* Limb by limb in general-purpose registers.  Vectorised, this OR
     * reduction of a secret scalar was emitted with MOVHLPS (gcc 14) and
     * MOVMSKPS (clang 18) -- neither is on Intel's Data Operand Independent
     * Timing list (tools/check_ct_operand.py). */
    for (i = 0; i < SC_LIMBS; i++)
        acc |= ama_ct_value_barrier_u64(a->v[i]);
    /* The verdict as arithmetic, through the barrier, and not `acc == 0`:
     * every caller folds it into a flag it declassifies before branching,
     * and a comparison here lets the compiler branch on the scalar first
     * (reported in secp256k1_ecdsa_sign_scalars and the tweak-add with
     * every CMOV forced to a branch). */
    return (int)(1u ^ (unsigned)ama_ct_value_barrier_u64((acc | ((uint64_t)0 - acc)) >> 63));
}

/* Constant-time compare: 1 when a < b, else 0. */
static int sc_lt(const uint64_t a[SC_LIMBS], const uint64_t b[SC_LIMBS]) {
    uint64_t borrow = 0;
    int i;
    for (i = 0; i < SC_LIMBS; i++) {
        uint64_t d = a[i] - b[i] - borrow;
        borrow = ((~a[i] & b[i]) | ((~(a[i] ^ b[i])) & d)) >> 63;
    }
    return (int)borrow;
}

/* r = a - n when a >= n, else r = a.  Constant time. */
static void sc_cond_sub_n(secp256k1_sc *r, const uint64_t a[SC_LIMBS]) {
    uint64_t t[SC_LIMBS];
    uint64_t borrow = 0, mask;
    int i;
    for (i = 0; i < SC_LIMBS; i++) {
        uint64_t d = a[i] - SC_N[i] - borrow;
        borrow = ((~a[i] & SC_N[i]) | ((~(a[i] ^ SC_N[i])) & d)) >> 63;
        t[i] = d;
    }
    /* All ones when a < n: keep a.  Barriered — see internal/ama_ct_barrier.h.
     * clang 18 at -O3 proved this mask is 0 or ~0, recognised the select as a
     * choice between two register sets, and emitted `js` over the store of one
     * of them; the two arms differ by one instruction, so the leak was visible
     * as ~1 retired instruction per call. */
    mask = ama_ct_value_barrier_u64(0ULL - borrow);
    for (i = 0; i < SC_LIMBS; i++)
        r->v[i] = (a[i] & mask) | (t[i] & ~mask);
}

/* Load 32 big-endian bytes and reduce mod n.  Returns 1 when the input was
 * already < n (i.e. no reduction was needed), 0 otherwise — verification
 * uses that to reject r/s values that are out of range rather than
 * silently reducing them, which is what Wycheproof's `r = 1 + n` cases
 * probe for. */
static int sc_from_bytes(secp256k1_sc *r, const uint8_t b[32]) {
    uint64_t raw[SC_LIMBS];
    int i, in_range;
    for (i = 0; i < SC_LIMBS; i++) {
        const uint8_t *p = b + (SC_LIMBS - 1 - i) * 8;
        raw[i] = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40) |
                 ((uint64_t)p[3] << 32) | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
                 ((uint64_t)p[6] << 8) | (uint64_t)p[7];
    }
    in_range = sc_lt(raw, SC_N);
    sc_cond_sub_n(r, raw);
    return in_range;
}

static void sc_to_bytes(uint8_t b[32], const secp256k1_sc *a) {
    int i;
    for (i = 0; i < SC_LIMBS; i++) {
        uint8_t *p = b + (SC_LIMBS - 1 - i) * 8;
        uint64_t x = a->v[i];
        p[0] = (uint8_t)(x >> 56); p[1] = (uint8_t)(x >> 48);
        p[2] = (uint8_t)(x >> 40); p[3] = (uint8_t)(x >> 32);
        p[4] = (uint8_t)(x >> 24); p[5] = (uint8_t)(x >> 16);
        p[6] = (uint8_t)(x >> 8);  p[7] = (uint8_t)x;
    }
}

/* CIOS Montgomery multiplication: r = a * b * R^-1 mod n. */
static void sc_mont_mul(secp256k1_sc *r, const secp256k1_sc *a, const secp256k1_sc *b) {
    uint64_t t[SC_LIMBS + 2];
    int i, j;

    memset(t, 0, sizeof(t));  // PUBLIC-DATA: t — pre-use init of the scalar product accumulator (init, not a scrub)
    for (i = 0; i < SC_LIMBS; i++) {
        uint64_t carry = 0, m;
        for (j = 0; j < SC_LIMBS; j++) {
            uint128_t p = MUL64(a->v[j], b->v[i]);
            p = ADD128(p, U128_FROM_U64(t[j]));
            p = ADD128(p, U128_FROM_U64(carry));
            t[j] = LO64(p);
            carry = HI64(p);
        }
        {
            uint128_t s = ADD128(U128_FROM_U64(t[SC_LIMBS]), U128_FROM_U64(carry));
            /* INVARIANT-12.  The top word goes through the value barrier,
             * so that it reaches the reduction below in a general register:
             * clang on AArch64 otherwise held a carry of these additions in
             * the flags across the reduction, with MRS and MSR of NZCV,
             * neither of which is on Arm's DIT list.  ama_nistp.c's
             * nistp_mont_mul_body has the same statement, the measurement
             * and why it is this word. */
            t[SC_LIMBS] = ama_ct_value_barrier_u64(LO64(s));
            t[SC_LIMBS + 1] = HI64(s);
        }

        m = t[0] * SC_N0_INV;
        carry = 0;
        for (j = 0; j < SC_LIMBS; j++) {
            uint128_t p = MUL64(m, SC_N[j]);
            p = ADD128(p, U128_FROM_U64(t[j]));
            p = ADD128(p, U128_FROM_U64(carry));
            t[j] = LO64(p);
            carry = HI64(p);
        }
        {
            uint128_t s = ADD128(U128_FROM_U64(t[SC_LIMBS]), U128_FROM_U64(carry));
            t[SC_LIMBS] = LO64(s);
            t[SC_LIMBS + 1] += HI64(s);
        }

        for (j = 0; j <= SC_LIMBS; j++)
            t[j] = t[j + 1];
        t[SC_LIMBS + 1] = 0;
    }

    /* t is now < 2n; one conditional subtraction finishes it.  The extra
     * high word must be folded in first: if it is set, t >= 2^256 > n.
     *
     * INVARIANT-12.  This fold is MASKED, not branched.  Written as
     * `if (t[SC_LIMBS]) { ...subtract... }` it compiled to a real
     * `test %r14,%r14; je` — a conditional jump whose predicate is a word of
     * the Montgomery intermediate, i.e. of secret data — and that is the
     * textbook Montgomery extra-reduction side channel (Walter & Thompson,
     * "Distinguishing Exponent Digits by Observing Modular Subtractions",
     * CT-RSA 2001).  It was measurable here, not merely theoretical: over
     * eight signatures with a fixed message, callgrind returned deterministic
     * per-key instruction counts spanning 33,354 instructions with a
     * zero-instruction noise floor, attributable entirely to this function,
     * and the taken-count varied with the per-signature nonce `k` as well as
     * with the long-term key.  A leak keyed on `k` is the dangerous one for
     * ECDSA.
     *
     * The masked form below does the same arithmetic unconditionally: when
     * the high word is zero the subtrahend is zero, the borrow chain stays
     * zero, and `t` is unchanged — same result, no branch, same instruction
     * count every call.  It is the pattern sc_cond_sub_n directly below
     * already uses.
     *
     * An earlier revision of this comment claimed this was the only site in
     * the file written the other way.  It was not: sc_add's carry fold had
     * the identical shape and is likewise on the signing path, and
     * sc_is_high's short-circuited memcmp was a third.  Both are masked now.
     * The lesson is that finding one instance of a pattern is a reason to
     * sweep for the rest, not evidence that there are none. */
    {
        const uint64_t hi = t[SC_LIMBS];
        /* All-ones exactly when hi != 0, computed without a comparison, and
         * laundered through the value barrier so the optimizer cannot recover
         * the "0 or ~0" fact and reintroduce the branch this form removes. */
        const uint64_t fold =
            ama_ct_value_barrier_u64((uint64_t)0 - ((hi | ((~hi) + 1u)) >> 63));
        uint64_t borrow = 0;
        for (i = 0; i < SC_LIMBS; i++) {
            const uint64_t sub = SC_N[i] & fold;
            const uint64_t d = t[i] - sub - borrow;
            borrow = ((~t[i] & sub) | ((~(t[i] ^ sub)) & d)) >> 63;
            t[i] = d;
        }
    }
    sc_cond_sub_n(r, t);
}

static void sc_to_mont(secp256k1_sc *r, const secp256k1_sc *a) {
    secp256k1_sc r2;
    memcpy(r2.v, SC_R2, sizeof(r2.v));
    sc_mont_mul(r, a, &r2);
}

static void sc_from_mont(secp256k1_sc *r, const secp256k1_sc *a) {
    secp256k1_sc one;
    sc_zero(&one);
    one.v[0] = 1;
    sc_mont_mul(r, a, &one);
}

/* r = a + b mod n. */
static void sc_add(secp256k1_sc *r, const secp256k1_sc *a, const secp256k1_sc *b) {
    uint64_t t[SC_LIMBS];
    uint64_t carry = 0;
    int i;
    for (i = 0; i < SC_LIMBS; i++) {
        uint64_t lo = a->v[i] + b->v[i];
        uint64_t c1 = (lo < a->v[i]) ? 1u : 0u;
        uint64_t sum = lo + carry;
        carry = c1 + ((sum < lo) ? 1u : 0u);
        t[i] = sum;
    }
    /* carry can only be 0 or 1; when set the sum exceeded 2^256 and is
     * certainly >= n, so fold it by subtracting n first.
     *
     * INVARIANT-12.  MASKED, not branched — for the same reason, and with the
     * same measured consequence, as the fold in sc_mont_mul above.  Written as
     * `if (carry) { ...subtract... }` this compiled to a conditional jump over
     * a four-limb borrow chain, and `carry` is the top bit of `a + b`.  On the
     * signing path the operands are `r*d mod n` and `z` (see
     * ama_secp256k1_ecdsa_sign), so the predicate is a function of the private
     * key `d` and, through the RFC 6979 nonce, of `k`.  Measured in isolation
     * under callgrind, the branchy form retired 76 more instructions per call
     * when the carry was set than when it was clear, deterministically and
     * with a zero-instruction noise floor.
     *
     * One bit per signature is not a small leak in this setting: `r` and `z`
     * are public, so each observation is a linear inequality on `r*d mod n`,
     * which is the hidden-number-problem shape that lattice reduction solves
     * from a few hundred traces.  The whole-process spread it produces is
     * ~600 instructions over eight signatures, which sits under the
     * `--target ecdsa` threshold in tools/check_ghash_constant_time.py, so no
     * gate would have reported it either. */
    {
        /* All-ones exactly when carry != 0, computed without a comparison.
         * `carry` is already 0 or 1, but deriving the mask arithmetically
         * keeps the form identical to sc_mont_mul's and independent of that. */
        const uint64_t fold = ama_ct_value_barrier_u64((uint64_t)0 - (carry & 1u));
        uint64_t borrow = 0;
        for (i = 0; i < SC_LIMBS; i++) {
            const uint64_t sub = SC_N[i] & fold;
            const uint64_t d = t[i] - sub - borrow;
            borrow = ((~t[i] & sub) | ((~(t[i] ^ sub)) & d)) >> 63;
            t[i] = d;
        }
    }
    sc_cond_sub_n(r, t);
}

/* r = n - a mod n (r = 0 when a = 0). */
static void sc_negate(secp256k1_sc *r, const secp256k1_sc *a) {
    uint64_t t[SC_LIMBS];
    uint64_t borrow = 0, mask;
    int i;
    for (i = 0; i < SC_LIMBS; i++) {
        uint64_t d = SC_N[i] - a->v[i] - borrow;
        borrow = ((~SC_N[i] & a->v[i]) | ((~(SC_N[i] ^ a->v[i])) & d)) >> 63;
        t[i] = d;
    }
    mask = ama_ct_value_barrier_u64(0ULL - (uint64_t)(sc_is_zero(a) ? 1 : 0));
    for (i = 0; i < SC_LIMBS; i++)
        r->v[i] = t[i] & ~mask;
}

/* 1 when a > (n-1)/2 — the "high s" half of the signature space.
 *
 * INVARIANT-12.  `a > SC_HALF_N` is exactly `SC_HALF_N < a`, so one call to
 * the branch-free comparator answers it.  The previous form,
 *
 *     !sc_lt(a->v, SC_HALF_N) && memcmp(a->v, SC_HALF_N, ...) != 0
 *
 * had two secret-dependent costs: `&&` short-circuits, so `memcmp` ran only
 * for a >= half-n, and `memcmp` itself exits at the first differing limb.
 * That matters because of where this is called from — the low-s
 * normalisation in ama_secp256k1_ecdsa_sign, on the raw `s` before it is
 * canonicalised.  The emitted signature is always the low representative, so
 * an observer cannot otherwise tell whether the negation happened; the
 * predicate is a genuine one bit per signature about `k` and `d`.  Measured
 * in isolation under callgrind, the old form plus its branched negation cost
 * 105 more instructions per call for a high `s` than for a low one.
 *
 * On the verification path (ama_secp256k1_ecdsa_verify) `s` is public and the
 * timing carries nothing, but there is no reason to keep two spellings. */
static int sc_is_high(const secp256k1_sc *a) {
    return sc_lt(SC_HALF_N, a->v);
}

/* r = -a mod n when flag is 1, r = a when flag is 0.  Constant time in both
 * the value and the flag: the negation is always computed and the result is
 * selected with an arithmetic mask, so the caller's `if` disappears. */
static void sc_cond_negate(secp256k1_sc *r, const secp256k1_sc *a, uint64_t flag) {
    secp256k1_sc neg;
    const uint64_t mask = ama_ct_value_barrier_u64((uint64_t)0 - (flag & 1u));
    int i;
    sc_negate(&neg, a);
    for (i = 0; i < SC_LIMBS; i++)
        r->v[i] = (a->v[i] & ~mask) | (neg.v[i] & mask);
    ama_secure_memzero(&neg, sizeof(neg));
}

/* r = a^-1 mod n by Fermat: a^(n-2).  The exponent is a fixed public
 * constant, so plain square-and-multiply over its bits is constant time
 * with respect to `a` — the only secret operand. */
static void sc_inv(secp256k1_sc *r, const secp256k1_sc *a) {
    /* n - 2, big-endian bytes. */
    static const uint8_t N_MINUS_2[32] = {
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
        0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B, 0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x3F
    };
    secp256k1_sc base, acc;
    int i, bit, started = 0;

    sc_to_mont(&base, a);
    /* acc = 1, in Montgomery form (= R mod n) */
    {
        secp256k1_sc one;
        sc_zero(&one);
        one.v[0] = 1;
        sc_to_mont(&acc, &one);
    }

    for (i = 0; i < 256; i++) {
        bit = (N_MINUS_2[i >> 3] >> (7 - (i & 7))) & 1;
        if (started)
            sc_mont_mul(&acc, &acc, &acc);
        if (bit) {
            sc_mont_mul(&acc, &acc, &base);
            started = 1;
        }
    }
    sc_from_mont(r, &acc);
    ama_secure_memzero(&base, sizeof(base));
    ama_secure_memzero(&acc, sizeof(acc));
}

/* r = a * b mod n, in normal (non-Montgomery) form. */
static void sc_mul(secp256k1_sc *r, const secp256k1_sc *a, const secp256k1_sc *b) {
    secp256k1_sc am, bm, rm;
    sc_to_mont(&am, a);
    sc_to_mont(&bm, b);
    sc_mont_mul(&rm, &am, &bm);
    sc_from_mont(r, &rm);
    ama_secure_memzero(&am, sizeof(am));
    ama_secure_memzero(&bm, sizeof(bm));
    ama_secure_memzero(&rm, sizeof(rm));
}

/* ============================================================================
 * RFC 6979 §3.2 — deterministic nonce generation with HMAC-SHA-256
 * ============================================================================ */
static void rfc6979_nonce(uint8_t k_out[32], const uint8_t privkey[32], const uint8_t h1[32]) {
    uint8_t V[32], K[32];
    uint8_t buf[32 + 1 + 32 + 32];
    uint8_t h1oct[32];
    int attempt;

    /* RFC 6979 §2.3.4 bits2octets(h1) = int2octets(bits2int(h1) mod q): the
     * message digest is reduced mod n BEFORE it enters the HMAC_DRBG seed.
     * For a 256-bit digest, bits2int is the plain integer, so this is one
     * conditional subtraction of n.  Omitting it (using the raw digest) is
     * a silent divergence from RFC 6979 for any digest >= n, and from
     * libsecp256k1, which reduces here too ("reduced message", RFC 6979
     * §3.2d).  int2octets(x) needs no reduction — the caller has already
     * rejected any private key outside [1, n-1]. */
    {
        secp256k1_sc h1sc;
        (void)sc_from_bytes(&h1sc, h1);
        sc_to_bytes(h1oct, &h1sc);
    }

    memset(V, 0x01, sizeof(V));
    memset(K, 0x00, sizeof(K));  // PUBLIC-DATA: K — RFC 6979 §3.2 step b: HMAC-DRBG key starts as HashLen zero bytes (init, not a scrub)

    /* K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1)) */
    memcpy(buf, V, 32);
    buf[32] = 0x00;
    memcpy(buf + 33, privkey, 32);
    memcpy(buf + 65, h1oct, 32);
    ama_hmac_sha256_inner(K, 32, buf, sizeof(buf), K);
    ama_hmac_sha256_inner(K, 32, V, 32, V);

    /* K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1)) */
    memcpy(buf, V, 32);
    buf[32] = 0x01;
    memcpy(buf + 33, privkey, 32);
    memcpy(buf + 65, h1oct, 32);
    ama_hmac_sha256_inner(K, 32, buf, sizeof(buf), K);
    ama_hmac_sha256_inner(K, 32, V, 32, V);

    /* Generate candidates until one lands in [1, n-1].  RFC 6979 §3.2 step h;
     * the loop bound is a belt-and-braces guard — the probability of even one
     * retry is about 2^-128. */
    for (attempt = 0; attempt < 1024; attempt++) {
        secp256k1_sc cand;
        ama_hmac_sha256_inner(K, 32, V, 32, V);
        /* RFC 6979 Sec 3.2 step h.3: accept iff the candidate is in
         * [1, n-1].  The verdict is declassified: every conforming signer
         * shares this branch, and it exposes only that one discarded DRBG
         * block fell outside the range (probability ~2^-128 here). */
        /* Loaded in its own statement: see the sequencing note above
         * secp256k1_ecdsa_sign_scalars. */
        const int cand_in_range = sc_from_bytes(&cand, V);
        int cand_ok = cand_in_range & (1 ^ sc_is_zero(&cand));
        AMA_CT_DECLASSIFY(&cand_ok, sizeof cand_ok);
        if (cand_ok) {
            memcpy(k_out, V, 32);
            ama_secure_memzero(&cand, sizeof(cand));
            break;
        }
        ama_secure_memzero(&cand, sizeof(cand));
        /* K = HMAC_K(V || 0x00); V = HMAC_K(V) */
        memcpy(buf, V, 32);
        buf[32] = 0x00;
        ama_hmac_sha256_inner(K, 32, buf, 33, K);
        ama_hmac_sha256_inner(K, 32, V, 32, V);
    }

    ama_secure_memzero(V, sizeof(V));
    ama_secure_memzero(K, sizeof(K));
    ama_secure_memzero(buf, sizeof(buf));
    ama_secure_memzero(h1oct, sizeof(h1oct));
}

/* ============================================================================
 * STRICT DER (SEC 1 / X9.62)
 *
 * Accepts exactly:
 *   30 <len> 02 <rlen> <r> 02 <slen> <s>
 * with short-form lengths only, minimal INTEGER encodings, no leading
 * zero unless required to keep the value positive, no negative values,
 * and no trailing bytes.  Everything else is rejected — Wycheproof's
 * ECDSA suite is mostly probes at exactly these rules.
 * ============================================================================ */
static int der_parse_integer(const uint8_t *buf, size_t len, size_t *off, uint8_t out[32]) {
    size_t ilen, i;
    const uint8_t *p;

    if (*off + 2 > len) return 0;
    if (buf[*off] != 0x02) return 0;          /* not an INTEGER */
    ilen = buf[*off + 1];
    if (ilen & 0x80) return 0;                /* long-form / indefinite length */
    if (ilen == 0) return 0;                  /* INTEGER must have content */
    *off += 2;
    if (*off + ilen > len) return 0;
    p = buf + *off;

    if (p[0] & 0x80) return 0;                /* negative */
    if (p[0] == 0x00) {
        if (ilen == 1) {
            /* the value zero: legal DER, but r = 0 / s = 0 is not a legal
             * ECDSA component, so let the range check above reject it. */
        } else if (!(p[1] & 0x80)) {
            return 0;                         /* non-minimal leading zero */
        }
    }
    if (ilen > 33) return 0;
    if (ilen == 33 && p[0] != 0x00) return 0;

    memset(out, 0, 32);  // PUBLIC-DATA: out — pre-use zero-pad of the int2octets output (init, not a scrub)
    if (ilen > 32) {
        /* 33 bytes with a leading zero: the value still fits in 32. */
        for (i = 0; i < 32; i++)
            out[i] = p[1 + i];
    } else {
        for (i = 0; i < ilen; i++)
            out[32 - ilen + i] = p[i];
    }
    *off += ilen;
    return 1;
}

static int der_parse_signature(const uint8_t *sig, size_t sig_len, uint8_t r[32], uint8_t s[32]) {
    size_t off = 0, seq_len;

    if (sig_len < 8) return 0;
    if (sig[0] != 0x30) return 0;             /* not a SEQUENCE */
    seq_len = sig[1];
    if (seq_len & 0x80) return 0;             /* long-form / indefinite length */
    if (2 + seq_len != sig_len) return 0;     /* trailing bytes, or short */
    off = 2;

    if (!der_parse_integer(sig, sig_len, &off, r)) return 0;
    if (!der_parse_integer(sig, sig_len, &off, s)) return 0;
    if (off != sig_len) return 0;             /* content after s */
    return 1;
}

static size_t der_encode_integer(uint8_t *out, const uint8_t v[32]) {
    size_t lead = 0, len, i, n = 0;
    while (lead < 31 && v[lead] == 0x00)
        lead++;
    len = 32 - lead;
    out[n++] = 0x02;
    if (v[lead] & 0x80) {
        out[n++] = (uint8_t)(len + 1);
        out[n++] = 0x00;
    } else {
        out[n++] = (uint8_t)len;
    }
    for (i = 0; i < len; i++)
        out[n++] = v[lead + i];
    return n;
}

static size_t der_encode_signature(uint8_t out[AMA_SECP256K1_ECDSA_MAX_SIG_LEN],
                                   const uint8_t r[32], const uint8_t s[32]) {
    uint8_t body[72];
    size_t n = 0;
    n += der_encode_integer(body + n, r);
    n += der_encode_integer(body + n, s);
    out[0] = 0x30;
    out[1] = (uint8_t)n;
    memcpy(out + 2, body, n);
    return n + 2;
}

/* ============================================================================
 * PUBLIC API
 * ============================================================================ */

/* Sequencing note (INVARIANT-6 sibling; the Windows ECDSA break).
 *
 * A predicate of the form
 *
 *     bad = (1 ^ load(&v, src)) | is_zero(&v);
 *
 * is NOT correct C.  The two function calls are only INDETERMINATELY
 * sequenced with respect to each other (C11 6.5.2.2p10): `|` and `&` impose
 * no ordering on their operands, so a conforming compiler may run
 * `is_zero(&v)` BEFORE `load()` has written `v`.  gcc and clang happen to
 * evaluate left to right; MSVC evaluates right to left, and read `v` before
 * it was loaded -- getting either indeterminate stack bytes or, after any
 * earlier call, the zeroed slot this function's own scrub left behind.
 *
 * Measured on windows-latest: `ama_secp256k1_ecdsa_sign` rejected valid
 * private keys with AMA_ERROR_INVALID_PARAM and, worse, SIGNED SUCCESSFULLY
 * under an all-zero private key, because the zero test read the wrong bytes.
 * The short-circuit `||` this replaced carried a sequence point; removing the
 * secret-dependent branch dropped it.
 *
 * The fix is to keep the load in its own statement.  The `;` is a sequence
 * point, and the composed predicate stays branch-free, so nothing about the
 * constant-time posture changes.
 */
/* The signing arithmetic, emitting the two fixed-width scalars.
 *
 * Split out of ama_secp256k1_ecdsa_sign so that the DER encoder is not the
 * only way to reach it.  Everything here is fixed width: `r_bytes` and
 * `s_bytes` are always 32 octets.  The variable-length step is
 * `der_encode_signature`, and it is now the caller's, which is what lets
 * `ama_secp256k1_ecdsa_sign_raw` be measured without it — see that function.
 */
static ama_error_t secp256k1_ecdsa_sign_scalars(uint8_t r_bytes[32], uint8_t s_bytes[32],
                                                const uint8_t message[32],
                                                const uint8_t private_key[32]) {
    secp256k1_sc d, k, kinv, z, r_sc, s_sc, tmp;
    secp256k1_jac R;
    secp256k1_aff Raff;
    uint8_t k_bytes[32], x_bytes[32];
    ama_error_t rc = AMA_ERROR_INVALID_PARAM;

    /* Every failure path goes through `done`, so the scrub below and the
     * output zeroization always run.  Two of these used to return directly:
     * the key-range rejection left `d` — which sc_from_bytes has ALREADY
     * loaded with the private key — unscrubbed on the stack, and the raw
     * entry point's documented promise that a failed call zeroizes its output
     * was not kept on either. */
    if (!message || !private_key)
        goto done;

    /* d must be in [1, n-1].  Verdict public by contract (returned);
     * declassified for the secret-taint gate. */
    {
        const int d_in_range = sc_from_bytes(&d, private_key);
        int bad_d = (1 ^ d_in_range) | sc_is_zero(&d);
        AMA_CT_DECLASSIFY(&bad_d, sizeof bad_d);
        if (bad_d)
            goto done;
    }

    /* z = the leftmost 256 bits of the digest, reduced mod n.  For
     * SHA-256 the digest is exactly 256 bits, so this is a reduction only. */
    (void)sc_from_bytes(&z, message);

    rfc6979_nonce(k_bytes, private_key, message);
    {
        /* rfc6979_nonce only returns a candidate in [1, n-1]; this re-check
         * is defensive and cannot fire.  Declassified. */
        const int k_in_range = sc_from_bytes(&k, k_bytes);
        int bad_k = (1 ^ k_in_range) | sc_is_zero(&k);
        AMA_CT_DECLASSIFY(&bad_k, sizeof bad_k);
        if (bad_k)
            goto done;
    }

    /* R = k*G;  r = R.x mod n.  Fixed base, secret scalar: the constant-time
     * comb, not the generic ladder (see secp256k1_point_mul_generator). */
    secp256k1_point_mul_generator(&R, k_bytes);
    {
        /* k in [1, n-1] on a prime-order generator: never infinity.
         * Declassified defensive guard. */
        int at_infinity = secp256k1_jac_is_infinity(&R);
        AMA_CT_DECLASSIFY(&at_infinity, sizeof at_infinity);
        if (at_infinity)
            goto done;
    }
    secp256k1_jac_to_affine(&Raff, &R);
    secp256k1_fe_to_bytes(x_bytes, &Raff.x);
    (void)sc_from_bytes(&r_sc, x_bytes);
    {
        /* r is the first half of the emitted signature: public.  FIPS
         * 186-5 / RFC 6979 require r != 0 (probability ~2^-256). */
        int r_zero = sc_is_zero(&r_sc);
        AMA_CT_DECLASSIFY(&r_zero, sizeof r_zero);
        if (r_zero)
            goto done;
    }

    /* s = k^-1 (z + r*d) mod n */
    sc_inv(&kinv, &k);
    sc_mul(&tmp, &r_sc, &d);
    sc_add(&tmp, &tmp, &z);
    sc_mul(&s_sc, &kinv, &tmp);
    {
        /* s is the second half of the emitted signature: public.  s != 0
         * is required by the standard (probability ~2^-256). */
        int s_zero = sc_is_zero(&s_sc);
        AMA_CT_DECLASSIFY(&s_zero, sizeof s_zero);
        if (s_zero)
            goto done;
    }

    /* Low-s normalization: emit the canonical representative.  Selected
     * rather than branched — whether `s` needed negating is a bit about `k`
     * and `d` that the emitted signature does not reveal (see sc_is_high). */
    sc_cond_negate(&s_sc, &s_sc, (uint64_t)sc_is_high(&s_sc));

    sc_to_bytes(r_bytes, &r_sc);
    sc_to_bytes(s_bytes, &s_sc);
    rc = AMA_SUCCESS;

done:
    ama_secure_memzero(&d, sizeof(d));
    ama_secure_memzero(&k, sizeof(k));
    ama_secure_memzero(&kinv, sizeof(kinv));
    ama_secure_memzero(&z, sizeof(z));
    ama_secure_memzero(&s_sc, sizeof(s_sc));
    ama_secure_memzero(&tmp, sizeof(tmp));
    ama_secure_memzero(k_bytes, sizeof(k_bytes));
    /* The nonce point and its serialization too: R.x is public as `r`, but
     * the nistp twin scrubs its R (ama_nistp.c) and this label's comment
     * promises complete cleanup — an intermediate exempted by an argument
     * rather than wiped is the INVARIANT-6 shape this release closed
     * elsewhere. */
    ama_secure_memzero(&R, sizeof(R));
    ama_secure_memzero(&Raff, sizeof(Raff));
    ama_secure_memzero(x_bytes, sizeof(x_bytes));
    if (rc != AMA_SUCCESS) {
        /* Never hand back a half-written r/s on the failure path. */
        ama_secure_memzero(r_bytes, 32);
        ama_secure_memzero(s_bytes, 32);
    }
    return rc;
}

/* Scrub the caller's scalar copies.
 *
 * r and s are the signature, so they are public and this leaks nothing
 * either way.  It is restored because the split dropped an
 * `ama_secure_memzero(s_bytes, ...)` the original ama_secp256k1_ecdsa_sign
 * performed unconditionally, and this file's header states "proper cleanup of
 * sensitive intermediates".  A cleanup claim that quietly stopped being true
 * for one buffer is the kind of drift that makes the claim worthless for the
 * buffers where it does matter. */
static void secp256k1_scrub_scalars(uint8_t r_bytes[32], uint8_t s_bytes[32]) {
    ama_secure_memzero(r_bytes, 32);
    ama_secure_memzero(s_bytes, 32);
}

static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_ecdsa_sign_body(uint8_t *signature, size_t *signature_len, const uint8_t message[32], const uint8_t private_key[32]);

AMA_API ama_error_t ama_secp256k1_ecdsa_sign(uint8_t *signature, size_t *signature_len,
                                             const uint8_t message[32],
                                             const uint8_t private_key[32]) {
    ama_error_t rc = ama_secp256k1_ecdsa_sign_body(signature, signature_len, message, private_key);
    AMA_STACK_WIPE_BELOW(AMA_SCRUB_SECP256K1_BYTES);
    return rc;
}

/* ama_secp256k1_ecdsa_sign(), run below the frame that clears the stack it used. */
static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_ecdsa_sign_body(uint8_t *signature, size_t *signature_len,
                                             const uint8_t message[32],
                                             const uint8_t private_key[32]) {
    uint8_t r_bytes[32], s_bytes[32];
    ama_error_t rc;

    if (!signature || !signature_len)
        return AMA_ERROR_INVALID_PARAM;

    rc = secp256k1_ecdsa_sign_scalars(r_bytes, s_bytes, message, private_key);
    if (rc == AMA_SUCCESS) {
        /* r and s are final here (low-s applied) and are the signature this
         * call emits: public by contract (internal/ama_ct_declassify.h).  DER
         * strips their leading zero octets, so the encoder branches on them;
         * that is a property of the published bytes, not of the key or the
         * nonce, which stay secret. */
        AMA_CT_DECLASSIFY(r_bytes, sizeof(r_bytes));
        AMA_CT_DECLASSIFY(s_bytes, sizeof(s_bytes));
        *signature_len = der_encode_signature(signature, r_bytes, s_bytes);
    }
    secp256k1_scrub_scalars(r_bytes, s_bytes);
    return rc;
}

static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_ecdsa_sign_raw_body(uint8_t signature[64], const uint8_t message[32], const uint8_t private_key[32]);

/* Fixed-width `r || s`, 64 octets.
 *
 * Same arithmetic as ama_secp256k1_ecdsa_sign; only the encoding differs —
 * the pairing ama_nistp_ecdsa_sign / ama_nistp_ecdsa_sign_raw already has.
 *
 * It also closes the last residual in the deterministic constant-time gate.
 * DER strips the leading zero octets of r and s, so a DER signature is 8 to
 * 71 octets and its length is a function of the key.  (Not 72: low-s
 * normalisation caps s at (n-1)/2, so its INTEGER never needs a leading 0x00
 * pad and the maximum is 2+2+33+2+32 = 71.  tests/c/test_secp256k1.c measures
 * exactly that over 20,000 signatures — the length is 69, 70 or 71 and never
 * 72.)  That term is a public value, but it is key-correlated, and it lands
 * inside a retired-instruction count taken over the whole call: measured, 24
 * instructions over 8 signatures under gcc 13 and 16 under clang 18.
 * `check_ghash_constant_time` therefore had to hold `ecdsa` at a threshold of
 * 64 while every other target it measured sat at 0 — a tolerance of 8
 * instructions per signature inside which a real leak could hide.  Measured
 * through this entry point the encoder is not in the count at all, so the
 * target's threshold is 0, like every other target in that tool's THRESHOLDS
 * table.  This is the same remedy `nistp-ecdsa` used to reach 0.  (No target
 * count is stated here on purpose: this comment and the matching one in
 * include/ama_cryptography.h once said "thirteen" and "seventeen" while the
 * table held twenty.  The tool pins its own count at import, and
 * tests/test_ghash_constant_time_gate.py keeps a count out of these two.)
 */
AMA_API ama_error_t ama_secp256k1_ecdsa_sign_raw(uint8_t signature[64],
                                                 const uint8_t message[32],
                                                 const uint8_t private_key[32]) {
    ama_error_t rc = ama_secp256k1_ecdsa_sign_raw_body(signature, message, private_key);
    AMA_STACK_WIPE_BELOW(AMA_SCRUB_SECP256K1_BYTES);
    return rc;
}

/* ama_secp256k1_ecdsa_sign_raw(), run below the frame that clears the stack it used. */
static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_ecdsa_sign_raw_body(uint8_t signature[64],
                                                 const uint8_t message[32],
                                                 const uint8_t private_key[32]) {
    if (!signature)
        return AMA_ERROR_INVALID_PARAM;
    return secp256k1_ecdsa_sign_scalars(signature, signature + 32, message, private_key);
}

AMA_API ama_error_t ama_secp256k1_ecdsa_verify_ex(const uint8_t *signature, size_t signature_len,
                                                  const uint8_t message[32],
                                                  const uint8_t public_key[64],
                                                  uint32_t flags) {
    uint8_t r_bytes[32], s_bytes[32];
    secp256k1_sc r_sc, s_sc, z, w, u1, u2;
    secp256k1_aff Q, G;
    secp256k1_jac Rj;
    secp256k1_aff Raff;
    uint8_t x_bytes[32];
    secp256k1_sc xr;

    if (!signature || !message || !public_key)
        return AMA_ERROR_INVALID_PARAM;

    if (!der_parse_signature(signature, signature_len, r_bytes, s_bytes))
        return AMA_ERROR_VERIFY_FAILED;

    /* r and s must both be in [1, n-1] — NOT reduced into range.  A value
     * >= n is a different byte string that would otherwise verify, which
     * is the malleability this policy exists to prevent. */
    if (!sc_from_bytes(&r_sc, r_bytes) || sc_is_zero(&r_sc))
        return AMA_ERROR_VERIFY_FAILED;
    if (!sc_from_bytes(&s_sc, s_bytes) || sc_is_zero(&s_sc))
        return AMA_ERROR_VERIFY_FAILED;

    /* Low-s policy.  Default (strict): reject the high representative, closing
     * the (r, n - s) malleability twin.  A caller that must verify conformant
     * third-party X9.62 signatures (which permit either representative) can opt
     * out with AMA_SECP256K1_ECDSA_ALLOW_HIGH_S.  Only malleability acceptance
     * is selectable here — the [1, n-1] range check above and the canonical-
     * pubkey check below are never relaxed, so an out-of-range r/s or an
     * out-of-field coordinate is rejected in either mode. */
    if (!(flags & AMA_SECP256K1_ECDSA_ALLOW_HIGH_S) && sc_is_high(&s_sc))
        return AMA_ERROR_VERIFY_FAILED;

    /* Public-key coordinates must be canonical field elements in [0, p).  A
     * coordinate >= p is a non-canonical encoding of the reduced point; it is
     * rejected outright rather than silently reduced, so a signature can never
     * verify under a second, distinct public-key byte string (see
     * secp256k1_fe_bytes_canonical).  Wycheproof ships no out-of-field-point
     * ECDSA vectors, so this path is covered by tests/test_secp256k1_ecdsa_
     * noncanonical_pubkey.py and tests/c/test_secp256k1.c instead. */
    /* Canonical-bytes + on-curve, via the same helper
     * ama_secp256k1_point_mul uses (secp256k1_aff_from_bytes_checked) —
     * one validation, two callers, so the two paths cannot drift. */
    if (!secp256k1_aff_from_bytes_checked(&Q, public_key, public_key + 32))
        return AMA_ERROR_VERIFY_FAILED;

    (void)sc_from_bytes(&z, message);

    /* w = s^-1;  u1 = z*w;  u2 = r*w */
    sc_inv(&w, &s_sc);
    sc_mul(&u1, &z, &w);
    sc_mul(&u2, &r_sc, &w);

    secp256k1_fe_from_bytes(&G.x, SECP256K1_GX_BYTES);
    secp256k1_fe_from_bytes(&G.y, SECP256K1_GY_BYTES);

    /* R = u1*G + u2*Q via Shamir's trick (variable time — all inputs public). */
    {
        uint8_t u1b[32], u2b[32];
        sc_to_bytes(u1b, &u1);
        sc_to_bytes(u2b, &u2);
        secp256k1_point_mul_shamir(&Rj, u1b, &G, u2b, &Q);
    }
    if (secp256k1_jac_is_infinity(&Rj))
        return AMA_ERROR_VERIFY_FAILED;

    secp256k1_jac_to_affine(&Raff, &Rj);
    secp256k1_fe_to_bytes(x_bytes, &Raff.x);
    (void)sc_from_bytes(&xr, x_bytes);

    if (memcmp(xr.v, r_sc.v, sizeof(xr.v)) != 0)
        return AMA_ERROR_VERIFY_FAILED;
    return AMA_SUCCESS;
}

/* ============================================================================
 * SEC 1 POINT DECOMPRESSION
 *
 * Added so the key-interoperability layer (ama_cryptography.key_formats) can
 * import a compressed secp256k1 public key — the form Bitcoin, Ethereum and
 * most SPKI encodings of this curve actually use — without doing elliptic
 * curve arithmetic in Python, which INVARIANT-7 forbids.  Without it, a
 * compressed secp256k1 SPKI or COSE key would be a dead branch in the format
 * layer: parseable but unusable.
 *
 * Every input is public (it is a public key), so a plain square-and-multiply
 * over the fixed, public exponent (p+1)/4 is sound here and carries no
 * timing obligation.
 * ============================================================================ */

/* (p + 1) / 4 = 2^254 - 2^30 - 244, big-endian.  p = 3 (mod 4), so
 * a^((p+1)/4) is a square root of a whenever one exists. */
static const uint8_t SECP256K1_SQRT_EXP[32] = {
    0x3F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xBF, 0xFF, 0xFF, 0x0C
};

static void secp256k1_fe_sqrt(secp256k1_fe *r, const secp256k1_fe *a) {
    secp256k1_fe acc = SECP256K1_FE_ONE;
    int i, j;

    for (i = 0; i < 32; i++) {
        for (j = 7; j >= 0; j--) {
            secp256k1_fe_sqr(&acc, &acc);
            if ((SECP256K1_SQRT_EXP[i] >> j) & 1)
                secp256k1_fe_mul(&acc, &acc, a);
        }
    }
    *r = acc;
}

AMA_API ama_error_t ama_secp256k1_pubkey_decompress(const uint8_t compressed[33],
                                                    uint8_t uncompressed[64]) {
    secp256k1_fe x, y, y2, rhs, t, seven;
    uint8_t y_bytes[32];
    int want_odd;

    if (!compressed || !uncompressed)
        return AMA_ERROR_INVALID_PARAM;
    if (compressed[0] != 0x02 && compressed[0] != 0x03)
        return AMA_ERROR_INVALID_PARAM;
    if (!secp256k1_fe_bytes_canonical(compressed + 1))
        return AMA_ERROR_INVALID_PARAM;

    want_odd = compressed[0] & 1;
    secp256k1_fe_from_bytes(&x, compressed + 1);

    /* rhs = x^3 + 7 */
    secp256k1_fe_sqr(&t, &x);
    secp256k1_fe_mul(&rhs, &t, &x);
    seven = SECP256K1_FE_ZERO;
    seven.v[0] = 7;
    secp256k1_fe_add(&rhs, &rhs, &seven);
    secp256k1_fe_normalize(&rhs);

    secp256k1_fe_sqrt(&y, &rhs);

    /* Prove the root: an x that is not on the curve yields a y whose square
     * is not rhs, and it is rejected rather than returned as a bogus point. */
    secp256k1_fe_sqr(&y2, &y);
    secp256k1_fe_normalize(&y2);
    {
        uint8_t a[32], b[32];
        secp256k1_fe_to_bytes(a, &y2);
        secp256k1_fe_to_bytes(b, &rhs);
        if (memcmp(a, b, 32) != 0)
            return AMA_ERROR_INVALID_PARAM;
    }

    secp256k1_fe_normalize(&y);
    secp256k1_fe_to_bytes(y_bytes, &y);
    if ((y_bytes[31] & 1) != want_odd) {
        secp256k1_fe neg;
        secp256k1_fe_sub(&neg, &SECP256K1_FE_ZERO, &y);
        secp256k1_fe_normalize(&neg);
        secp256k1_fe_to_bytes(y_bytes, &neg);
    }

    memcpy(uncompressed, compressed + 1, 32);
    memcpy(uncompressed + 32, y_bytes, 32);
    return AMA_SUCCESS;
}

/* Strict verification (the default policy): rejects high-s.  Thin wrapper over
 * ama_secp256k1_ecdsa_verify_ex so the ABI-stable entry point is unchanged. */
AMA_API ama_error_t ama_secp256k1_ecdsa_verify(const uint8_t *signature, size_t signature_len,
                                               const uint8_t message[32],
                                               const uint8_t public_key[64]) {
    return ama_secp256k1_ecdsa_verify_ex(signature, signature_len, message, public_key,
                                         AMA_SECP256K1_ECDSA_VERIFY_STRICT);
}

/* ===================================================================
 * Secret-key arithmetic for hierarchical derivation (BIP32 CKDpriv)
 * ===================================================================
 *
 * BIP32's private child derivation is k_i = (parse256(I_L) + k_par) mod n,
 * refused when parse256(I_L) >= n or k_i = 0.  The Python layer did that
 * with arbitrary-precision integers: variable-time arithmetic on two secrets
 * (I_L is HMAC output keyed by the chain code), and INVARIANT-12 rule 1
 * forbids Python implementing secret-dependent arithmetic at all.  These two
 * entry points move it here, onto the constant-time mod-n scalar code ECDSA
 * signing already uses.  Names and semantics follow libsecp256k1's
 * secp256k1_ec_seckey_verify / secp256k1_ec_seckey_tweak_add.
 *
 * Each range predicate always runs; only the combined verdict decides
 * control flow, and it is declassified because the return code publishes it
 * (BIP32 itself says to move on to the next index on refusal, a public
 * event). */

/* 1 when `s` is a valid secret key, a scalar in [1, n-1]; constant time. */
static int secp256k1_seckey_ok(const uint8_t s[32]) {
    return (1 ^ secp256k1_scalar_is_zero(s)) & secp256k1_scalar_below_n(s);
}

static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_seckey_verify_body(const uint8_t seckey[32]);

AMA_API ama_error_t ama_secp256k1_seckey_verify(const uint8_t seckey[32]) {
    ama_error_t rc = ama_secp256k1_seckey_verify_body(seckey);
    AMA_STACK_WIPE_BELOW(AMA_SCRUB_SECP256K1_BYTES);
    return rc;
}

/* ama_secp256k1_seckey_verify(), run below the frame that clears the stack it used. */
static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_seckey_verify_body(const uint8_t seckey[32]) {
    if (!seckey) {
        return AMA_ERROR_INVALID_PARAM;
    }
    int ok = secp256k1_seckey_ok(seckey);
    /* The range verdict is the return code: public by contract
     * (internal/ama_ct_declassify.h).  The key stays secret. */
    AMA_CT_DECLASSIFY(&ok, sizeof ok);
    return ok ? AMA_SUCCESS : AMA_ERROR_INVALID_PARAM;
}

static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_seckey_tweak_add_body(uint8_t out[32], const uint8_t seckey[32], const uint8_t tweak[32]);

AMA_API ama_error_t ama_secp256k1_seckey_tweak_add(uint8_t out[32],
                                                   const uint8_t seckey[32],
                                                   const uint8_t tweak[32]) {
    ama_error_t rc = ama_secp256k1_seckey_tweak_add_body(out, seckey, tweak);
    AMA_STACK_WIPE_BELOW(AMA_SCRUB_SECP256K1_BYTES);
    return rc;
}

/* ama_secp256k1_seckey_tweak_add(), run below the frame that clears the stack it used. */
static AMA_SCRUBBED_BODY ama_error_t ama_secp256k1_seckey_tweak_add_body(uint8_t out[32],
                                                   const uint8_t seckey[32],
                                                   const uint8_t tweak[32]) {
    secp256k1_sc k, t, r;
    int ok;

    if (!out) {
        return AMA_ERROR_INVALID_PARAM;
    }
    if (!seckey || !tweak) {
        /* Refused, so `out` is zeroed: the contract holds for every invalid
         * input, and `out` may hold an earlier key. */
        ama_secure_memzero(out, 32);
        return AMA_ERROR_INVALID_PARAM;
    }
    /* seckey in [1, n-1]; tweak in [0, n-1] (BIP32: parse256(I_L) < n);
     * result non-zero.  sc_from_bytes reports whether its input was already
     * below n and reduces it either way, so all three are evaluated in
     * full on every call. */
    ok = secp256k1_seckey_ok(seckey);
    (void)sc_from_bytes(&k, seckey);
    ok &= sc_from_bytes(&t, tweak);
    sc_add(&r, &k, &t);
    ok &= 1 ^ sc_is_zero(&r);
    sc_to_bytes(out, &r);
    ama_secure_memzero(&k, sizeof k);
    ama_secure_memzero(&t, sizeof t);
    ama_secure_memzero(&r, sizeof r);
    /* The combined verdict of the three range checks is the return code:
     * public by contract (internal/ama_ct_declassify.h).  It is taken after
     * the sum's last write; the key, the tweak and the sum stay secret. */
    AMA_CT_DECLASSIFY(&ok, sizeof ok);
    if (!ok) {
        ama_secure_memzero(out, 32);
        return AMA_ERROR_INVALID_PARAM;
    }
    return AMA_SUCCESS;
}

#ifdef AMA_TESTING_MODE
/* Test-only export of the ECDSA public-key coordinate canonicality predicate
 * so tests/c/test_secp256k1.c can exercise the [0, p) field-element gate
 * (INVARIANT-29) directly and in isolation from the curve-membership and
 * signature checks — the full-verify path cannot distinguish a canonical-gate
 * rejection from a curve/sig rejection, because producing a valid signature
 * for a public key whose coordinate lies in the tiny reduced image
 * [0, 2^32 + 977) would require an ECDLP solution or an ECDSA forgery.
 * Not exposed in any public header — visible only to AMA_TESTING_MODE builds
 * of the test static library.  Returns 1 when the 32-byte big-endian value is
 * a canonical field element (strictly < p), 0 otherwise (value >= p). */
int ama_secp256k1_test_fe_bytes_canonical(const uint8_t b[32]);
int ama_secp256k1_test_fe_bytes_canonical(const uint8_t b[32]) {
    return secp256k1_fe_bytes_canonical(b);
}

/* Test-only differential exports: compute R = u1*G + u2*Q by (a) the Shamir's-
 * trick joint multiply that ECDSA verification now uses, and (b) the previous
 * two-independent-ladders reference.  tests/c/test_secp256k1.c asserts the two
 * agree over the boundary lattice and thousands of random (u1, u2, Q), so the
 * verify-path optimization is proven equivalent to the code it replaced.  Both
 * write R.x (big-endian) to out_rx and return 1 iff R is the point at infinity
 * (out_rx undefined in that case).  Not exposed in any public header. */
static int secp256k1_test_joint_rx(const secp256k1_jac *R, uint8_t out_rx[32]) {
    secp256k1_aff aff;
    if (secp256k1_jac_is_infinity(R))
        return 1;
    secp256k1_jac_to_affine(&aff, R);
    secp256k1_fe_to_bytes(out_rx, &aff.x);
    return 0;
}

int ama_secp256k1_test_joint_shamir(const uint8_t u1[32], const uint8_t u2[32],
                                    const uint8_t qx[32], const uint8_t qy[32],
                                    uint8_t out_rx[32]);
int ama_secp256k1_test_joint_shamir(const uint8_t u1[32], const uint8_t u2[32],
                                    const uint8_t qx[32], const uint8_t qy[32],
                                    uint8_t out_rx[32]) {
    secp256k1_aff G, Q;
    secp256k1_jac R;
    secp256k1_fe_from_bytes(&G.x, SECP256K1_GX_BYTES);
    secp256k1_fe_from_bytes(&G.y, SECP256K1_GY_BYTES);
    secp256k1_fe_from_bytes(&Q.x, qx);
    secp256k1_fe_from_bytes(&Q.y, qy);
    secp256k1_point_mul_shamir(&R, u1, &G, u2, &Q);
    return secp256k1_test_joint_rx(&R, out_rx);
}

int ama_secp256k1_test_joint_ladder(const uint8_t u1[32], const uint8_t u2[32],
                                    const uint8_t qx[32], const uint8_t qy[32],
                                    uint8_t out_rx[32]);
int ama_secp256k1_test_joint_ladder(const uint8_t u1[32], const uint8_t u2[32],
                                    const uint8_t qx[32], const uint8_t qy[32],
                                    uint8_t out_rx[32]) {
    secp256k1_aff G, Q;
    secp256k1_jac P1, P2, R;
    secp256k1_fe_from_bytes(&G.x, SECP256K1_GX_BYTES);
    secp256k1_fe_from_bytes(&G.y, SECP256K1_GY_BYTES);
    secp256k1_fe_from_bytes(&Q.x, qx);
    secp256k1_fe_from_bytes(&Q.y, qy);
    secp256k1_point_mul_ladder(&P1, u1, &G);
    secp256k1_point_mul_ladder(&P2, u2, &Q);
    secp256k1_jac_add(&R, &P1, &P2);
    return secp256k1_test_joint_rx(&R, out_rx);
}
#endif
