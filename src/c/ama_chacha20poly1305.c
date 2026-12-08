/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_chacha20poly1305.c
 * @brief ChaCha20-Poly1305 AEAD (RFC 8439)
 * @author Andrew E. A., Steel Security Advisors LLC
 * @date 2026-04-06
 *
 * Implements ChaCha20-Poly1305 authenticated encryption with associated data.
 *
 * Security properties:
 * - ChaCha20 stream cipher: 256-bit key, 96-bit nonce, 32-bit counter
 * - Poly1305 one-time authenticator: 128-bit tag, constant-time
 * - No table lookups on secret data (immune to cache-timing attacks)
 * - Constant-time Poly1305; radix-2^44 where a native 64x64->128
 *   multiply exists, radix-2^26 otherwise (see the limb-width note
 *   above the context type)
 * - Conforms to RFC 8439 (supersedes RFC 7539)
 */

#include "internal/ama_string_ops.h"  /* first: no vector register holds what memcpy/memset move */
#include "../include/ama_cryptography.h"
#include "../include/ama_dispatch.h"
#include "../include/ama_uint128.h"
#include "internal/ama_ct_barrier.h"
#include "internal/ama_stack_wipe.h"
#include "internal/ama_ct_declassify.h"
#include <string.h>
#include <stdint.h>

/* ============================================================================
 * CHACHA20 QUARTER ROUND AND BLOCK FUNCTION (RFC 8439 Section 2.1-2.3)
 * ============================================================================ */

/**
 * Left rotate a 32-bit value by n bits.
 */
static inline uint32_t rotl32(uint32_t v, int n) {
    return (v << n) | (v >> (32 - n));
}

/**
 * ChaCha20 quarter round (RFC 8439 Section 2.1).
 * Operates on four 32-bit words of the state.
 */
static inline void chacha20_quarter_round(uint32_t *a, uint32_t *b,
                                          uint32_t *c, uint32_t *d) {
    *a += *b; *d ^= *a; *d = rotl32(*d, 16);
    *c += *d; *b ^= *c; *b = rotl32(*b, 12);
    *a += *b; *d ^= *a; *d = rotl32(*d, 8);
    *c += *d; *b ^= *c; *b = rotl32(*b, 7);
}

/**
 * Load a 32-bit little-endian word from a byte buffer.
 *
 * memcpy with an explicit 4-byte length is the idiomatic bounds-safe
 * form: compilers lower it to a single unaligned load on x86-64 /
 * AArch64 (same codegen as a per-byte accumulator), and static
 * analyzers trust the length parameter — avoiding interprocedural
 * false positives when callers hand in pointers that originate from
 * heap allocations elsewhere in the call graph.
 */
static inline uint32_t load32_le(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    return v;
}

/**
 * Store a 32-bit value as little-endian bytes.
 */
static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/**
 * Store a 64-bit value as little-endian bytes.
 */
static inline void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

/**
 * ChaCha20 block function (RFC 8439 Section 2.3).
 *
 * Produces a 64-byte keystream block from the key, counter, and nonce.
 * State layout (16 x uint32_t):
 *   [0..3]   = constants ("expand 32-byte k")
 *   [4..11]  = key (256 bits)
 *   [12]     = block counter (32-bit)
 *   [13..15] = nonce (96 bits)
 */
static void chacha20_block(const uint8_t key[32], uint32_t counter,
                           const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t state[16];
    uint32_t working[16];
    int i;

    /* Constants: "expand 32-byte k" */
    state[0]  = 0x61707865;
    state[1]  = 0x3320646e;
    state[2]  = 0x79622d32;
    state[3]  = 0x6b206574;

    /* Key */
    for (i = 0; i < 8; i++)
        state[4 + i] = load32_le(key + i * 4);

    /* Counter */
    state[12] = counter;

    /* Nonce */
    state[13] = load32_le(nonce);
    state[14] = load32_le(nonce + 4);
    state[15] = load32_le(nonce + 8);

    /* Copy initial state to working state */
    memcpy(working, state, sizeof(state));

    /* 20 rounds = 10 double-rounds (column round + diagonal round) */
    for (i = 0; i < 10; i++) {
        /* Column rounds */
        chacha20_quarter_round(&working[0], &working[4], &working[8],  &working[12]);
        chacha20_quarter_round(&working[1], &working[5], &working[9],  &working[13]);
        chacha20_quarter_round(&working[2], &working[6], &working[10], &working[14]);
        chacha20_quarter_round(&working[3], &working[7], &working[11], &working[15]);
        /* Diagonal rounds */
        chacha20_quarter_round(&working[0], &working[5], &working[10], &working[15]);
        chacha20_quarter_round(&working[1], &working[6], &working[11], &working[12]);
        chacha20_quarter_round(&working[2], &working[7], &working[8],  &working[13]);
        chacha20_quarter_round(&working[3], &working[4], &working[9],  &working[14]);
    }

    /* Add original state to working state and serialize */
    for (i = 0; i < 16; i++)
        store32_le(out + i * 4, working[i] + state[i]);

    /* `state[4..11]` is the raw 256-bit key and `working` starts as a copy of
     * it.  Every caller below scrubs its own buffers under an explicit
     * INVARIANT-6 rationale; the one holding the key itself was omitted, and
     * a stack-residue probe found the key after every AEAD call.  Both are
     * scrubbed here, at the source, and ama_secure_stack_wipe() at the public
     * entry points covers whatever the compiler copied. */
    ama_secure_memzero(state, sizeof(state));
    ama_secure_memzero(working, sizeof(working));
}

/**
 * ChaCha20 encryption/decryption (symmetric, XOR with keystream).
 * Counter starts at the specified value.
 *
 * Fast path: When the runtime dispatcher has selected an 8-way block
 * function (currently AVX2 on x86-64), messages of >= 512 bytes are
 * processed in 512-byte chunks, generating eight keystream blocks per
 * call. The AVX2 keystream is byte-identical to the scalar path, so
 * RFC 8439 KATs apply unchanged. Remaining bytes fall through to the
 * scalar single-block loop.
 */
static void chacha20_xor(const uint8_t key[32], uint32_t initial_counter,
                         const uint8_t nonce[12],
                         const uint8_t *input, uint8_t *output, size_t len) {
    /* 512-byte keystream buffer covers both the 8-way AVX2 path and
     * any trailing scalar blocks. Zeroed at the end regardless. */
    uint8_t keystream[512];
    uint32_t counter = initial_counter;

    const ama_dispatch_table_t *dt = ama_get_dispatch_table();
    if (dt->chacha20_block_x8) {
        while (len >= 512) {
            dt->chacha20_block_x8(key, nonce, counter, keystream);
            for (size_t i = 0; i < 512; i++)
                output[i] = input[i] ^ keystream[i];
            input  += 512;
            output += 512;
            len    -= 512;
            counter += 8;
        }
    }

    while (len > 0) {
        chacha20_block(key, counter, nonce, keystream);
        size_t block_len = (len < 64) ? len : 64;
        for (size_t i = 0; i < block_len; i++)
            output[i] = input[i] ^ keystream[i];
        input += block_len;
        output += block_len;
        len -= block_len;
        counter++;
    }

    ama_secure_memzero(keystream, sizeof(keystream));
}

/* ============================================================================
 * POLY1305 ONE-TIME AUTHENTICATOR (RFC 8439 Section 2.5)
 *
 * Uses 5 limbs of uint32_t, each holding ~26 bits, for constant-time
 * 130-bit arithmetic. No secret-dependent branches.
 * ============================================================================ */

/* Limb width selection.
 *
 * RFC 8439's accumulator is 130 bits.  Splitting it into five 26-bit
 * limbs keeps every partial product inside a 64-bit type, which is what
 * a strictly portable implementation needs — but it costs 25 multiplies
 * per 16-byte block.  On any target with a native 64x64 -> 128 multiply
 * the same accumulator splits into three limbs of 44/44/42 bits and the
 * block costs 9 multiplies instead.
 *
 * `__SIZEOF_INT128__` is the right gate: it is defined by GCC and Clang
 * exactly when `unsigned __int128` exists *and* lowers to a hardware
 * widening multiply, which is every 64-bit target this library builds
 * for.  MSVC and 32-bit targets keep the five-limb path.  The two paths
 * are pinned against each other by the RFC 8439 vectors and the
 * vendored Wycheproof chacha20_poly1305 corpus, both of which run
 * whichever path the build selected.
 */
#if defined(__SIZEOF_INT128__) && (defined(__GNUC__) || defined(__clang__))
#define AMA_POLY1305_LIMBS_64 1
#endif

#ifdef AMA_POLY1305_LIMBS_64

/** 44-bit limb masks. h2 is the top limb and holds 42 bits (130 - 88). */
#define POLY1305_M44 0x00000fffffffffffULL
#define POLY1305_M42 0x000003ffffffffffULL

/**
 * Poly1305 context, radix-2^44 (three limbs).
 */
typedef struct {
    uint64_t r[3];       /* Clamped r key in 44/44/42-bit limbs */
    uint64_t rs[2];      /* r[1]*20 and r[2]*20, the 2^132 fold — see
                          * poly1305_init() for why 20 and not the 5 that
                          * appears when limbs are aligned to 2^130 itself */
    uint64_t h[3];       /* Accumulator in 44/44/42-bit limbs */
    uint64_t pad[2];     /* s key (last 16 bytes of the OTK), little-endian */
    uint8_t buf[16];     /* Partial block buffer */
    size_t buf_len;      /* Bytes in partial block buffer */
} poly1305_ctx;

#else

/**
 * Poly1305 context for incremental MAC computation, radix-2^26.
 */
typedef struct {
    uint32_t r[5];       /* Clamped r key in 26-bit limbs */
    uint32_t s[4];       /* s key (last 16 bytes of poly1305 OTK) */
    uint32_t h[5];       /* Accumulator in 26-bit limbs */
    uint8_t buf[16];     /* Partial block buffer */
    size_t buf_len;      /* Bytes in partial block buffer */
} poly1305_ctx;

#endif /* AMA_POLY1305_LIMBS_64 */

/**
 * Initialize Poly1305 with a 32-byte one-time key.
 * First 16 bytes = r (clamped), last 16 bytes = s.
 */
static void poly1305_init(poly1305_ctx *ctx, const uint8_t key[32]) {
#ifdef AMA_POLY1305_LIMBS_64
    uint8_t r_bytes[16];
    uint64_t rlo, rhi;

    memcpy(r_bytes, key, 16);

    /* Clamp r (RFC 8439 Section 2.5.2) */
    r_bytes[3]  &= 0x0f;
    r_bytes[7]  &= 0x0f;
    r_bytes[11] &= 0x0f;
    r_bytes[15] &= 0x0f;
    r_bytes[4]  &= 0xfc;
    r_bytes[8]  &= 0xfc;
    r_bytes[12] &= 0xfc;

    rlo = (uint64_t)load32_le(r_bytes)      | ((uint64_t)load32_le(r_bytes + 4)  << 32);
    rhi = (uint64_t)load32_le(r_bytes + 8)  | ((uint64_t)load32_le(r_bytes + 12) << 32);

    ctx->r[0] = rlo & POLY1305_M44;
    ctx->r[1] = ((rlo >> 44) | (rhi << 20)) & POLY1305_M44;
    ctx->r[2] = (rhi >> 24) & POLY1305_M42;

    /* Folding constants for the two product terms that land above the
     * modulus.  With 44-bit limbs, h[1]*r[2] and h[2]*r[1] both sit at
     * 2^132, and 2^132 = 4 * 2^130 == 4 * 5 == 20 (mod 2^130 - 5) — so
     * the constant is 20, not the 5 that appears when limbs are aligned
     * to 2^130 itself.  r is clamped below 2^124 and each limb below
     * 2^44, so r[i]*20 stays well inside 64 bits. */
    ctx->rs[0] = ctx->r[1] * 20;
    ctx->rs[1] = ctx->r[2] * 20;

    ctx->pad[0] = (uint64_t)load32_le(key + 16) | ((uint64_t)load32_le(key + 20) << 32);
    ctx->pad[1] = (uint64_t)load32_le(key + 24) | ((uint64_t)load32_le(key + 28) << 32);

    ctx->h[0] = 0;
    ctx->h[1] = 0;
    ctx->h[2] = 0;
    ctx->buf_len = 0;

    ama_secure_memzero(r_bytes, sizeof(r_bytes));
#else
    uint8_t r_bytes[16];

    memcpy(r_bytes, key, 16);

    /* Clamp r (RFC 8439 Section 2.5.2) */
    r_bytes[3]  &= 0x0f;
    r_bytes[7]  &= 0x0f;
    r_bytes[11] &= 0x0f;
    r_bytes[15] &= 0x0f;
    r_bytes[4]  &= 0xfc;
    r_bytes[8]  &= 0xfc;
    r_bytes[12] &= 0xfc;

    /* Load r into 26-bit limbs */
    uint32_t t0 = load32_le(r_bytes);
    uint32_t t1 = load32_le(r_bytes + 4);
    uint32_t t2 = load32_le(r_bytes + 8);
    uint32_t t3 = load32_le(r_bytes + 12);

    ctx->r[0] = t0 & 0x03ffffff;
    ctx->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x03ffffff;
    ctx->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x03ffffff;
    ctx->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x03ffffff;
    ctx->r[4] = (t3 >> 8) & 0x03ffffff;

    /* Load s key */
    ctx->s[0] = load32_le(key + 16);
    ctx->s[1] = load32_le(key + 20);
    ctx->s[2] = load32_le(key + 24);
    ctx->s[3] = load32_le(key + 28);

    /* Zero accumulator and buffer */
    ctx->h[0] = 0;
    ctx->h[1] = 0;
    ctx->h[2] = 0;
    ctx->h[3] = 0;
    ctx->h[4] = 0;
    ctx->buf_len = 0;

    /* Scrub the clamped one-time Poly1305 r key from the stack, matching the
     * radix-2^44 branch above (INVARIANT-6).  r_bytes holds the authenticator
     * key; recovering it for a (key, nonce) enables tag forgery. */
    ama_secure_memzero(r_bytes, sizeof(r_bytes));
#endif /* AMA_POLY1305_LIMBS_64 */
}

/**
 * Absorb `nblocks` consecutive 16-byte blocks.
 *
 * hibit is 1 for normal blocks and 0 for the final partial block, which
 * the caller has already zero-padded and terminated with its own 0x01
 * byte (RFC 8439 Section 2.5.1).  A partial block is therefore always
 * absorbed on its own with nblocks == 1.
 *
 * Accumulator update per block: h = ((h + msg) * r) mod (2^130 - 5).
 *
 * The accumulator and key limbs are hoisted into locals across the whole
 * run rather than round-tripped through `ctx` per block.  For a 64 KiB
 * payload that is 4096 blocks, and the reload of five (or three) limbs
 * per block is pure overhead on a value nothing outside this function
 * can observe mid-run.
 */
#ifdef AMA_POLY1305_LIMBS_64

static void poly1305_blocks(poly1305_ctx *ctx, const uint8_t *m,
                            size_t nblocks, uint32_t hibit) {
    const uint64_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2];
    const uint64_t s1 = ctx->rs[0], s2 = ctx->rs[1];
    uint64_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2];
    /* 2^128 sits at bit 40 of the top limb (128 - 44 - 44 = 40). */
    const uint64_t hi = hibit ? (UINT64_C(1) << 40) : 0;

    while (nblocks--) {
        uint64_t t0 = (uint64_t)load32_le(m)     | ((uint64_t)load32_le(m + 4)  << 32);
        uint64_t t1 = (uint64_t)load32_le(m + 8) | ((uint64_t)load32_le(m + 12) << 32);
        m += 16;

        h0 += t0 & POLY1305_M44;
        h1 += ((t0 >> 44) | (t1 << 20)) & POLY1305_M44;
        h2 += (t1 >> 24) + hi;

        /* Schoolbook 3x3 with the 2^130 == 5 folding applied to the
         * limbs that would land above the modulus. */
        ama_uint128 d0 = AMA_U128_ADD(AMA_U128_ADD(
                             AMA_MUL64(h0, r0), AMA_MUL64(h1, s2)), AMA_MUL64(h2, s1));
        ama_uint128 d1 = AMA_U128_ADD(AMA_U128_ADD(
                             AMA_MUL64(h0, r1), AMA_MUL64(h1, r0)), AMA_MUL64(h2, s2));
        ama_uint128 d2 = AMA_U128_ADD(AMA_U128_ADD(
                             AMA_MUL64(h0, r2), AMA_MUL64(h1, r1)), AMA_MUL64(h2, r0));

        uint64_t c;
        h0 = AMA_U128_LO(d0) & POLY1305_M44;
        c  = AMA_U128_LO(AMA_U128_SHR(d0, 44));
        d1 = AMA_U128_ADD64(d1, c);
        h1 = AMA_U128_LO(d1) & POLY1305_M44;
        c  = AMA_U128_LO(AMA_U128_SHR(d1, 44));
        d2 = AMA_U128_ADD64(d2, c);
        h2 = AMA_U128_LO(d2) & POLY1305_M42;
        c  = AMA_U128_LO(AMA_U128_SHR(d2, 42));
        h0 += c * 5;
        c = h0 >> 44; h0 &= POLY1305_M44;
        h1 += c;
    }

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
}

#else

static void poly1305_blocks(poly1305_ctx *ctx, const uint8_t *m,
                            size_t nblocks, uint32_t hibit) {
    uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2];
    uint32_t r3 = ctx->r[3], r4 = ctx->r[4];
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2];
    uint32_t h3 = ctx->h[3], h4 = ctx->h[4];

    /* 5*r for reduction */
    uint32_t s1 = r1 * 5;
    uint32_t s2 = r2 * 5;
    uint32_t s3 = r3 * 5;
    uint32_t s4 = r4 * 5;

    while (nblocks--) {
        /* Add message block to accumulator */
        uint32_t t0 = load32_le(m);
        uint32_t t1 = load32_le(m + 4);
        uint32_t t2 = load32_le(m + 8);
        uint32_t t3 = load32_le(m + 12);
        m += 16;

        h0 += t0 & 0x03ffffff;
        h1 += ((t0 >> 26) | (t1 << 6)) & 0x03ffffff;
        h2 += ((t1 >> 20) | (t2 << 12)) & 0x03ffffff;
        h3 += ((t2 >> 14) | (t3 << 18)) & 0x03ffffff;
        h4 += (t3 >> 8) | (hibit << 24);

        /* h *= r (mod 2^130 - 5), using the identity:
         * (a * 2^130) mod (2^130 - 5) = a * 5 */
        uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3
                    + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4
                    + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0
                    + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1
                    + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2
                    + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        /* Carry propagation */
        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x03ffffff; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x03ffffff; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x03ffffff; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x03ffffff; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x03ffffff; h0 += c * 5;
        c = h0 >> 26;             h0 &= 0x03ffffff;                h1 += c;
    }

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
}

#endif /* AMA_POLY1305_LIMBS_64 */

/** Absorb exactly one block. */
static void poly1305_block(poly1305_ctx *ctx, const uint8_t block[16],
                           uint32_t hibit) {
    poly1305_blocks(ctx, block, 1, hibit);
}

/**
 * Feed data into the Poly1305 MAC computation.
 */
static void poly1305_update(poly1305_ctx *ctx, const uint8_t *data,
                            size_t len) {
    /* If there's buffered data, try to complete a block */
    if (ctx->buf_len > 0) {
        size_t want = 16 - ctx->buf_len;
        if (len < want) {
            memcpy(ctx->buf + ctx->buf_len, data, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buf + ctx->buf_len, data, want);
        poly1305_block(ctx, ctx->buf, 1);
        data += want;
        len -= want;
        ctx->buf_len = 0;
    }

    /* Process full 16-byte blocks */
    if (len >= 16) {
        size_t nblocks = len / 16;
        poly1305_blocks(ctx, data, nblocks, 1);
        data += nblocks * 16;
        len  -= nblocks * 16;
    }

    /* Buffer remaining bytes */
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

/**
 * Finalize Poly1305 and produce the 16-byte tag.
 * Constant-time final reduction and tag computation.
 */
static void poly1305_final(poly1305_ctx *ctx, uint8_t tag[16]) {
    /* Absorb the buffered partial block, if any.
     *
     * poly1305_update never leaves a full block buffered -- it absorbs at 16
     * -- so on every reachable path 0 < buf_len < 16 here.  The two cases
     * are nevertheless spelled out, each as the RFC 8439 Section 2.5.1 MAC
     * input for that case: a full buffered block is a full block (high bit
     * set, as the update path would have absorbed it) and a partial block
     * is padded with 0x01 and absorbed with the high bit clear.  Nothing is
     * silently dropped or clamped.
     *
     * The padded block is built positionally rather than by
     * `memcpy(block, ctx->buf, buf_len); block[buf_len] = 0x01`.  clang 21's
     * security.ArrayBound reported that store as out of bounds, and kept
     * reporting it behind the `>= sizeof` check above.  Measured (clang 19
     * `--analyze` with the alpha checker and a state dump at the store;
     * clang-tidy 21.1.6 reports the same line): the path it follows inlines
     * poly1305_update twice from chacha20poly1305_compute_tag -- the AAD,
     * then the padding that completes its block -- and takes the second
     * call's "less than a block remains" branch, which the real padding
     * length (exactly the remainder) never takes.  On that path the
     * analyzer's value for buf_len is an unsigned sum, `D + 16`, with `D`
     * constrained to the top fifteen values of size_t: in 1..15 only by
     * wraparound, and its range arithmetic on that form does not carry the
     * `>= sizeof` check through to the index.  A local copy of buf_len,
     * padding before the copy, and padding ctx->buf in place by index all
     * report the same.  Here every index into `block` and `ctx->buf` is the
     * loop counter, bounded by sizeof(block) in this function -- the
     * stronger property for a reader too: the bound no longer lives in
     * another function.  buf_len is message length, public; it selects
     * which of three public values each byte takes and nothing else.
     * `block` is fully written, so no pre-zero is needed, and it is
     * scrubbed on exit (INVARIANT-6). */
    if (ctx->buf_len >= sizeof(ctx->buf)) {
        poly1305_block(ctx, ctx->buf, 1);
    } else if (ctx->buf_len > 0) {
        uint8_t block[16];
        size_t i;
        for (i = 0; i < sizeof(block); i++) {
            block[i] = (i < ctx->buf_len)    ? ctx->buf[i]
                       : (i == ctx->buf_len) ? (uint8_t)0x01
                                             : (uint8_t)0x00;
        }
        poly1305_block(ctx, block, 0); /* hibit = 0 for partial block */
        ama_secure_memzero(block, sizeof(block));
    }

#ifdef AMA_POLY1305_LIMBS_64
    {
        uint64_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2];
        uint64_t c;

        /* Final carry chain: the block loop leaves h weakly reduced. */
        c = h1 >> 44; h1 &= POLY1305_M44;
        h2 += c; c = h2 >> 42; h2 &= POLY1305_M42;
        h0 += c * 5; c = h0 >> 44; h0 &= POLY1305_M44;
        h1 += c; c = h1 >> 44; h1 &= POLY1305_M44;
        h2 += c; c = h2 >> 42; h2 &= POLY1305_M42;
        h0 += c * 5; c = h0 >> 44; h0 &= POLY1305_M44;
        h1 += c;

        /* Mandatory conditional subtraction of p = 2^130 - 5
         * (RFC 8439 Section 2.5.1).  Compute g = h + 5; if g overflows
         * 2^130 then h >= p and g (mod 2^130) is the reduced value.
         * Branchless: the borrow bit of `g2 - 2^130` selects. */
        uint64_t g0 = h0 + 5;  c = g0 >> 44; g0 &= POLY1305_M44;
        uint64_t g1 = h1 + c;  c = g1 >> 44; g1 &= POLY1305_M44;
        uint64_t g2 = h2 + c - (UINT64_C(1) << 42);

        /* g2's bit 63 is set exactly when the subtraction underflowed,
         * i.e. when h < p and h must be kept.
         *
         * Through the value barrier: without it the three lines below
         * are one select on whether h >= p, which clang 18.1 emits as CMOV
         * and may emit as a branch (Memcheck reported it with every CMOV
         * forced to one). */
        uint64_t mask = ama_ct_value_barrier_u64((uint64_t)0 - (g2 >> 63));   /* all ones => keep h */
        h0 = (h0 & mask) | (g0 & ~mask);
        h1 = (h1 & mask) | (g1 & ~mask);
        h2 = (h2 & mask) | (g2 & ~mask);

        /* Recombine the 44-bit limbs into two 64-bit words. */
        uint64_t lo = (h0        | (h1 << 44));
        uint64_t hi = ((h1 >> 20) | (h2 << 24));

        /* tag = (h + s) mod 2^128 */
        uint64_t t = lo + ctx->pad[0];
        uint64_t carry = (t < lo) ? 1u : 0u;
        uint64_t tag_lo = t;
        uint64_t tag_hi = hi + ctx->pad[1] + carry;

        store32_le(tag,       (uint32_t)tag_lo);
        store32_le(tag + 4,   (uint32_t)(tag_lo >> 32));
        store32_le(tag + 8,   (uint32_t)tag_hi);
        store32_le(tag + 12,  (uint32_t)(tag_hi >> 32));

        ama_secure_memzero(ctx, sizeof(*ctx));
        return;
    }
#else
    /* Final reduction: fully reduce h mod 2^130 - 5 */
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2];
    uint32_t h3 = ctx->h[3], h4 = ctx->h[4];

    /* After processing, do a final carry chain */
    uint32_t c;
    c = h1 >> 26; h1 &= 0x03ffffff; h2 += c;
    c = h2 >> 26; h2 &= 0x03ffffff; h3 += c;
    c = h3 >> 26; h3 &= 0x03ffffff; h4 += c;
    c = h4 >> 26; h4 &= 0x03ffffff; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x03ffffff; h1 += c;

    /* Compute h - (2^130 - 5) = h - p. If h >= p, we need to reduce. */
    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x03ffffff;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x03ffffff;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x03ffffff;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x03ffffff;
    uint32_t g4 = h4 + c - (1 << 26);

    /* If g4's top bit is clear (no borrow), h >= p so use g; otherwise use h.
     * When h >= p: g4 bit31 = 0, (g4>>31) = 0, mask = 0-1 = 0xffffffff => select g.
     * When h <  p: g4 bit31 = 1 (underflow), (g4>>31) = 1, mask = 1-1 = 0 => select h. */
    uint32_t mask = (g4 >> 31) - 1;

    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);
    h3 = (h3 & ~mask) | (g3 & mask);
    h4 = (h4 & ~mask) | (g4 & mask);

    /* Reassemble h into four 32-bit words */
    uint64_t f;
    f = (uint64_t)h0 | ((uint64_t)h1 << 26);
    uint32_t w0 = (uint32_t)f;
    f = ((uint64_t)h1 >> 6) | ((uint64_t)h2 << 20);
    uint32_t w1 = (uint32_t)f;
    f = ((uint64_t)h2 >> 12) | ((uint64_t)h3 << 14);
    uint32_t w2 = (uint32_t)f;
    f = ((uint64_t)h3 >> 18) | ((uint64_t)h4 << 8);
    uint32_t w3 = (uint32_t)f;

    /* tag = (h + s) mod 2^128 */
    f = (uint64_t)w0 + ctx->s[0];             w0 = (uint32_t)f;
    f = (uint64_t)w1 + ctx->s[1] + (f >> 32); w1 = (uint32_t)f;
    f = (uint64_t)w2 + ctx->s[2] + (f >> 32); w2 = (uint32_t)f;
    f = (uint64_t)w3 + ctx->s[3] + (f >> 32); w3 = (uint32_t)f;

    store32_le(tag,      w0);
    store32_le(tag + 4,  w1);
    store32_le(tag + 8,  w2);
    store32_le(tag + 12, w3);

    /* Scrub context */
    ama_secure_memzero(ctx, sizeof(*ctx));
#endif /* AMA_POLY1305_LIMBS_64 */
}

/* ============================================================================
 * POLY1305 KEY GENERATION (RFC 8439 Section 2.6)
 * ============================================================================ */

/**
 * Generate the one-time Poly1305 key by running ChaCha20 with counter=0.
 * The first 32 bytes of the output are used as the Poly1305 key.
 */
static void poly1305_key_gen(const uint8_t key[32], const uint8_t nonce[12],
                             uint8_t poly_key[32]) {
    uint8_t block[64];
    chacha20_block(key, 0, nonce, block);
    memcpy(poly_key, block, 32);
    ama_secure_memzero(block, sizeof(block));
}

/* ============================================================================
 * CHACHA20-POLY1305 AEAD (RFC 8439 Section 2.8)
 * ============================================================================ */

/**
 * Compute the Poly1305 tag over the AEAD construction:
 *   AAD || pad(AAD) || ciphertext || pad(CT) || len(AAD) as 8-byte LE || len(CT) as 8-byte LE
 */
static void chacha20poly1305_compute_tag(const uint8_t poly_key[32],
                                         const uint8_t *aad, size_t aad_len,
                                         const uint8_t *ciphertext,
                                         size_t ct_len, uint8_t tag[16]) {
    poly1305_ctx ctx;
    uint8_t pad[16];
    uint8_t lengths[16];
    size_t pad_len;

    poly1305_init(&ctx, poly_key);

    /* AAD */
    if (aad_len > 0)
        poly1305_update(&ctx, aad, aad_len);

    /* Pad AAD to 16-byte boundary.
     *
     * The pad bytes themselves are zero (RFC 8439 §2.8 mandates zero
     * padding) and not secret, but `pad` is on the stack of a function
     * that handles the secret Poly1305 key derivative; INVARIANT-6
     * blanket-applies the secure scrub primitive to every zero of a
     * stack buffer in the AEAD critical path so a future refactor
     * cannot accidentally weaken the discipline (a bare memset is one
     * `pad`-rename away from scrubbing a key spill). */
    pad_len = (16 - (aad_len % 16)) % 16;
    if (pad_len > 0) {
        ama_secure_memzero(pad, pad_len);
        poly1305_update(&ctx, pad, pad_len);
    }

    /* Ciphertext */
    if (ct_len > 0)
        poly1305_update(&ctx, ciphertext, ct_len);

    /* Pad ciphertext to 16-byte boundary (same scrub rationale as the
     * AAD pad block above). */
    pad_len = (16 - (ct_len % 16)) % 16;
    if (pad_len > 0) {
        ama_secure_memzero(pad, pad_len);
        poly1305_update(&ctx, pad, pad_len);
    }

    /* Lengths as 8-byte little-endian */
    store64_le(lengths, (uint64_t)aad_len);
    store64_le(lengths + 8, (uint64_t)ct_len);
    poly1305_update(&ctx, lengths, 16);

    poly1305_final(&ctx, tag);
}

/* ============================================================================
 * RFC 8439 §2.8 length limit
 *
 * ChaCha20's block counter is 32 bits and the AEAD construction spends
 * counter 0 on the Poly1305 one-time key, so the payload occupies counters
 * 1 .. 2^32-1: at most (2^32 - 1) blocks of 64 bytes = 256 GiB - 64 B.
 *
 * Overrunning it is not a graceful degradation.  The counter wraps back to 0
 * and the plaintext bytes at that offset are XORed with the very block whose
 * first 32 bytes ARE the Poly1305 key r||s for this (key, nonce).  A caller
 * who knows or can guess those 64 plaintext bytes — a header, a run of zeros
 * in a disk image — recovers the authenticator key and can forge tags for
 * that nonce.  So this is an authentication break, not just a keystream
 * repeat, which is why it is refused rather than truncated.
 *
 * Unreachable on a 32-bit size_t, and rare on 64-bit, but "rare" is the
 * wrong bar for a check this cheap: ama_aes_gcm.c already carries the
 * equivalent SP 800-38D guard, and leaving one AEAD in the tree without the
 * other is the inconsistency, not the guard.  The uint64_t cast keeps the
 * comparison meaningful where size_t is narrower.
 * ============================================================================ */
#define AMA_CHACHA20POLY1305_MAX_PLAINTEXT_BYTES (((uint64_t)UINT32_MAX) * 64ULL)

/* ============================================================================
 * PUBLIC API
 * ============================================================================ */

static AMA_SCRUBBED_BODY ama_error_t ama_chacha20poly1305_encrypt_body(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *plaintext, size_t pt_len, const uint8_t *aad, size_t aad_len, uint8_t *ciphertext, uint8_t tag[16]);

/**
 * @brief ChaCha20-Poly1305 AEAD encryption (RFC 8439)
 *
 * Encrypts plaintext and produces ciphertext + 16-byte authentication tag.
 *
 * @param key        32-byte ChaCha20 key
 * @param nonce      12-byte nonce
 * @param plaintext  Plaintext to encrypt (can be NULL if pt_len == 0)
 * @param pt_len     Length of plaintext
 * @param aad        Additional authenticated data (can be NULL if aad_len == 0)
 * @param aad_len    Length of AAD
 * @param ciphertext Output: ciphertext (same length as plaintext)
 * @param tag        Output: 16-byte authentication tag
 * @return AMA_SUCCESS or error code
 */
ama_error_t ama_chacha20poly1305_encrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *plaintext, size_t pt_len,
    const uint8_t *aad, size_t aad_len,
    uint8_t *ciphertext,
    uint8_t tag[16]
) {
    ama_error_t rc = ama_chacha20poly1305_encrypt_body(key, nonce, plaintext, pt_len, aad, aad_len, ciphertext, tag);
    AMA_STACK_WIPE_BELOW(AMA_SCRUB_AEAD_BYTES);
    return rc;
}

/* ama_chacha20poly1305_encrypt(), run below the frame that clears the stack it used. */
static AMA_SCRUBBED_BODY ama_error_t ama_chacha20poly1305_encrypt_body(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *plaintext, size_t pt_len,
    const uint8_t *aad, size_t aad_len,
    uint8_t *ciphertext,
    uint8_t tag[16]
) {
    uint8_t poly_key[32];

    if (!key || !nonce || !tag) return AMA_ERROR_INVALID_PARAM;
    if (pt_len > 0 && (!plaintext || !ciphertext)) return AMA_ERROR_INVALID_PARAM;
    if (aad_len > 0 && !aad) return AMA_ERROR_INVALID_PARAM;

    /* RFC 8439 §2.8 length limit — see the constant above for why exceeding
     * it discloses the Poly1305 one-time key rather than merely repeating
     * keystream. */
    if ((uint64_t)pt_len > AMA_CHACHA20POLY1305_MAX_PLAINTEXT_BYTES)
        return AMA_ERROR_INVALID_PARAM;

    /* Step 1: Generate Poly1305 one-time key (counter = 0) */
    poly1305_key_gen(key, nonce, poly_key);

    /* Step 2: Encrypt plaintext with ChaCha20 (counter starts at 1) */
    if (pt_len > 0)
        chacha20_xor(key, 1, nonce, plaintext, ciphertext, pt_len);

    /* Step 3: Compute Poly1305 tag over AAD and ciphertext */
    chacha20poly1305_compute_tag(poly_key, aad, aad_len, ciphertext, pt_len,
                                 tag);

    ama_secure_memzero(poly_key, sizeof(poly_key));
    /* chacha20_block scrubs its own state; the copies the compiler made of
     * it (and of the NEON/AVX2 kernels' state) are cleared by the entry
     * point, which wipes the stack this body used. */
    return AMA_SUCCESS;
}

static AMA_SCRUBBED_BODY ama_error_t ama_chacha20poly1305_decrypt_body(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ciphertext, size_t ct_len, const uint8_t *aad, size_t aad_len, const uint8_t tag[16], uint8_t *plaintext);

/**
 * @brief ChaCha20-Poly1305 AEAD decryption (RFC 8439)
 *
 * Verifies authentication tag and decrypts ciphertext.
 * Fail-closed: on AMA_ERROR_VERIFY_FAILED the plaintext buffer is not
 * modified (no plaintext was ever written, so there is nothing to
 * scrub; matches the scalar AES-GCM decrypt contract).
 *
 * @param key        32-byte ChaCha20 key
 * @param nonce      12-byte nonce
 * @param ciphertext Ciphertext to decrypt
 * @param ct_len     Length of ciphertext
 * @param aad        Additional authenticated data (can be NULL if aad_len == 0)
 * @param aad_len    Length of AAD
 * @param tag        16-byte authentication tag to verify
 * @param plaintext  Output: decrypted plaintext (same length as ciphertext);
 *                   not modified on tag mismatch
 * @return AMA_SUCCESS or AMA_ERROR_VERIFY_FAILED
 */
ama_error_t ama_chacha20poly1305_decrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t tag[16],
    uint8_t *plaintext
) {
    ama_error_t rc = ama_chacha20poly1305_decrypt_body(key, nonce, ciphertext, ct_len, aad, aad_len, tag, plaintext);
    AMA_STACK_WIPE_BELOW(AMA_SCRUB_AEAD_BYTES);
    return rc;
}

/* ama_chacha20poly1305_decrypt(), run below the frame that clears the stack it used. */
static AMA_SCRUBBED_BODY ama_error_t ama_chacha20poly1305_decrypt_body(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t *aad, size_t aad_len,
    const uint8_t tag[16],
    uint8_t *plaintext
) {
    uint8_t poly_key[32];
    uint8_t computed_tag[16];

    if (!key || !nonce || !tag) return AMA_ERROR_INVALID_PARAM;
    if (ct_len > 0 && (!ciphertext || !plaintext)) return AMA_ERROR_INVALID_PARAM;
    if (aad_len > 0 && !aad) return AMA_ERROR_INVALID_PARAM;

    /* Mirror of the encrypt-side limit: a ciphertext this long could only
     * have come from an encryptor that ignored the bound, so decrypting it
     * would reproduce the same counter wrap. */
    if ((uint64_t)ct_len > AMA_CHACHA20POLY1305_MAX_PLAINTEXT_BYTES)
        return AMA_ERROR_INVALID_PARAM;

    /* Step 1: Generate Poly1305 one-time key (counter = 0) */
    poly1305_key_gen(key, nonce, poly_key);

    /* Step 2: Compute Poly1305 tag over AAD and ciphertext BEFORE decrypting */
    chacha20poly1305_compute_tag(poly_key, aad, aad_len, ciphertext, ct_len,
                                 computed_tag);

    ama_secure_memzero(poly_key, sizeof(poly_key));

    /* Step 3: Verify tag (constant-time comparison) + unified post-verify
     * control flow.
     *
     * The compare itself was always constant-time — ama_consttime_memcmp
     * accumulates all 16 bytes with no early exit, so the *position* of a
     * forgery has never been observable, which is the oracle that would let
     * an attacker build a tag byte by byte.
     *
     * What was observable was coarser and structural: the verify-pass and
     * verify-fail paths were two different straight lines.  Each arm of the
     * `if` carried its OWN ama_secure_memzero() call site, and only the pass
     * arm went on to evaluate `if (ct_len > 0)`.  Two call sites the compiler
     * lays out independently, plus one extra test on one side, is
     * class-dependent work — small, but systematic, and dudect measures
     * exactly that.  The `chacha20-neon` SIMD slot on ubuntu-24.04-arm
     * reported |t| = 7.68 against a 4.5 threshold in 2 of 3 rounds with a
     * consistent sign, which is the signature of a systematic effect rather
     * than host noise (a noisy host produces excursions that flip sign).
     *
     * ama_aes256_gcm_decrypt() in ama_aes_gcm.c had already been given this
     * treatment — the comment above its `tag_match` records closing the same
     * lane for AES-GCM — and this path was simply
     * never brought into line with it.  Same remedy here: hoist the compare
     * to a value, share ONE scrub call site, and drive the decrypt length
     * from a constant-time mask of tag_match so both classes execute the
     * same instruction-sequence shape and only the iteration count differs.
     *
     * SECURITY (unchanged contract): on AMA_ERROR_VERIFY_FAILED the caller's
     * plaintext buffer is not modified.  `bounded_len` is 0 whenever
     * tag_match is 0, so chacha20_xor is not entered on the failing path —
     * the same fail-closed property the early return provided, without the
     * divergent control flow.  Zeroing the caller's plaintext on failure
     * would corrupt memory that was never written, so it is still not done.
     */
    int tag_match = (ama_consttime_memcmp(computed_tag, tag, 16) == 0);
    /* The verdict is the AMA_ERROR_VERIFY_FAILED this returns, and it bounds
     * the decryption below so a forgery writes no plaintext: public by
     * contract (internal/ama_ct_declassify.h).  The comparison above is
     * constant time; the tags and the key stay secret. */
    AMA_CT_DECLASSIFY(&tag_match, sizeof(tag_match));
    ama_secure_memzero(computed_tag, sizeof(computed_tag));

    /* Step 4: Decrypt ciphertext with ChaCha20 (counter starts at 1),
     * bounded by the verify result. */
    /* Laundered through the value barrier so the optimiser cannot turn
     * `ct_len & mask` back into a conditional on tag_match (which derives
     * from the key); see the same site in ama_aes_gcm.c. */
    size_t match_mask = (size_t)ama_ct_value_barrier_u64((uint64_t)0 - (uint64_t)tag_match);
    size_t bounded_len = ct_len & match_mask;
    if (bounded_len > 0)
        chacha20_xor(key, 1, nonce, ciphertext, plaintext, bounded_len);

    /* Masked return-code selection.  The ternary form of this line was
     * the one class-dependent instruction left in the ct_len == 0
     * accept/reject pair: gcc 13 -O2/-O3 on aarch64 compiles it to a
     * `cbnz` whose reject arm is one instruction longer than the accept
     * arm — the dudect tag-verify lane times exactly that window, and
     * the `chacha20-neon` sweep slot measured the residue at |t| = 8.08
     * (3/3 rounds, consistently accept-faster) after the v3.3.0 rewrite
     * above had removed every larger asymmetry.  QEMU instruction traces
     * of the two classes are byte-identical for 166,799 instructions and
     * then split at precisely this selection.  The mask form pins the
     * accept and reject returns to one instruction sequence; the
     * aead-verify instruction-invariance gate (tools/
     * check_ghash_constant_time.py --target aead-verify) holds it there.
     * The accept/reject outcome itself is public via the return code —
     * this is measurement hygiene for the lane and hardening symmetry,
     * not a secrecy fix. */
    _Static_assert(AMA_SUCCESS == 0,
                   "masked return-code selection relies on AMA_SUCCESS == 0");
    {
        ama_error_t rc = (ama_error_t)((int)AMA_ERROR_VERIFY_FAILED &
                                       (int)(int32_t)(uint32_t)~(uint64_t)match_mask);
        /* The entry point clears the stack after this returns, on both
         * classes alike — see the AES-GCM decrypt tail and the aead-verify
         * gate. */
        return rc;
    }
}
